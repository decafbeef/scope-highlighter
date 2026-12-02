import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.HighlightColor;
import burp.api.montoya.logging.Logging;
import burp.api.montoya.proxy.http.InterceptedRequest;
import burp.api.montoya.proxy.http.ProxyRequestHandler;
import burp.api.montoya.proxy.http.ProxyRequestReceivedAction;
import burp.api.montoya.proxy.http.ProxyRequestToBeSentAction;

import javax.swing.*;
import java.awt.*;
import java.util.*;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Config is edited live in the "Scope Highlighter" tab (saved in Burp preferences), two sections:
 *   [scope] - hosts/IPs in scope (rows left uncolored; everything else greyed out)
 *   [hide]  - hosts that are always noise and should never show up in Proxy history
 * Hidden hosts are added to Burp's TLS pass-through (so HTTPS never reaches the
 * history) and plain-HTTP requests to them are dropped. [scope] always wins.
 */
public class ScopeHighlighter implements BurpExtension {

    private static final HighlightColor IN = HighlightColor.NONE;
    private static final HighlightColor OUT = HighlightColor.GRAY;

    private static final String PREF_CONFIG = "config";
    private static final String PREF_RULES = "passThroughRules"; // rules we added, newline separated

    record Config(Set<String> scope, Set<String> hide, List<String> warnings) {}

    private volatile Set<String> scope = Set.of();
    private volatile Set<String> hide = Set.of();
    private MontoyaApi api;
    private Logging log;
    private JLabel status;

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        this.log = api.logging();
        api.extension().setName("Scope Highlighter");

        String saved = api.persistence().preferences().getString(PREF_CONFIG);
        if (saved == null) {
            saved = DEFAULT_CONFIG;
        }

        buildUi(saved);
        apply(saved);

        api.proxy().registerRequestHandler(new ProxyRequestHandler() {
            @Override
            public ProxyRequestReceivedAction handleRequestReceived(InterceptedRequest req) {
                String host = req.httpService().host().toLowerCase();
                boolean in = matches(host, scope);
                if (!in && matches(host, hide)) {
                    // HTTPS to these hosts is passed through; this catches plain HTTP.
                    return ProxyRequestReceivedAction.drop();
                }
                req.annotations().setHighlightColor(in ? IN : OUT);
                return ProxyRequestReceivedAction.continueWith(req);
            }

            @Override
            public ProxyRequestToBeSentAction handleRequestToBeSent(InterceptedRequest req) {
                return ProxyRequestToBeSentAction.continueWith(req);
            }
        });

        // Don't leave our pass-through rules behind when the extension is unloaded.
        api.extension().registerUnloadingHandler(() -> applyPassThrough(List.of()));

        log.logToOutput("Scope Highlighter loaded.");
    }

    // ---------------------------------------------------------------- matching

    /** Exact match, or subdomain match (host ends with ".<entry>"). */
    static boolean matches(String host, Set<String> entries) {
        if (entries.contains(host)) {
            return true;
        }
        for (String e : entries) {
            if (host.endsWith("." + e)) {
                return true;
            }
        }
        return false;
    }

    // ---------------------------------------------------------------- config

    static Config parse(List<String> lines) {
        Set<String> scope = new LinkedHashSet<>();
        Set<String> hide = new LinkedHashSet<>();
        List<String> warnings = new ArrayList<>();
        Set<String> cur = scope; // lines before any section count as scope

        for (String raw : lines) {
            String l = raw.trim();
            if (l.isEmpty() || l.startsWith("#") || l.startsWith(";")) {
                continue;
            }
            if (l.startsWith("[") && l.endsWith("]")) {
                String sec = l.substring(1, l.length() - 1).trim().toLowerCase();
                cur = switch (sec) {
                    case "scope" -> scope;
                    case "hide" -> hide;
                    default -> {
                        warnings.add("unknown section [" + sec + "] ignored");
                        yield null;
                    }
                };
                continue;
            }
            if (cur != null) {
                String h = normalize(l);
                if (!h.isEmpty()) {
                    cur.add(h);
                }
            }
        }
        return new Config(scope, hide, warnings);
    }

    /** Accepts pasted junk like "https://*.Example.com:8443/path  # note" -> "example.com". */
    static String normalize(String s) {
        s = s.toLowerCase().split("\\s+", 2)[0];      // drop trailing comments/whitespace
        int scheme = s.indexOf("://");
        if (scheme >= 0) {
            s = s.substring(scheme + 3);
        }
        s = s.split("[/?#]", 2)[0];                   // drop path/query
        if (s.startsWith("[")) {                       // [ipv6]:port
            int end = s.indexOf(']');
            return end > 0 ? s.substring(1, end) : s;
        }
        if (s.chars().filter(c -> c == ':').count() == 1) {
            s = s.substring(0, s.indexOf(':'));        // host:port
        }
        while (s.startsWith("*.") || s.startsWith(".")) {
            s = s.substring(s.startsWith("*.") ? 2 : 1);
        }
        return s;
    }

    private void apply(String text) {
        Config cfg = parse(Arrays.asList(text.split("\\R")));
        cfg.warnings().forEach(w -> log.logToError(w));

        this.scope = cfg.scope();
        this.hide = cfg.hide();
        api.persistence().preferences().setString(PREF_CONFIG, text);

        // Build pass-through rules, but never for a hidden entry that would also
        // swallow an in-scope host (e.g. hide google.com while api.google.com is in scope).
        List<String> rules = new ArrayList<>();
        for (String h : cfg.hide()) {
            boolean overlaps = matches(h, cfg.scope())
                    || cfg.scope().stream().anyMatch(s -> s.endsWith("." + h));
            if (overlaps) {
                log.logToOutput("Not hiding " + h + ": overlaps an in-scope entry");
            } else {
                rules.add("^(?:.*\\.)?" + h.replace(".", "\\.") + "$");
            }
        }
        boolean ok = applyPassThrough(rules);

        String msg = "Loaded " + cfg.scope().size() + " scope / " + cfg.hide().size()
                + " hidden entries"
                + (ok ? " (" + rules.size() + " TLS pass-through rules)" : " (TLS pass-through update FAILED, see Errors)");
        setStatus(msg);
        log.logToOutput(msg);
    }

    // ---------------------------------------------------------------- TLS pass-through

    /**
     * Replaces the pass-through rules this extension added last time with {@code newRules},
     * leaving any rules the user added by hand untouched.
     */
    private boolean applyPassThrough(List<String> newRules) {
        try {
            var prefs = api.persistence().preferences();
            String prev = prefs.getString(PREF_RULES);
            Set<String> ours = new HashSet<>(newRules);
            if (prev != null && !prev.isEmpty()) {
                ours.addAll(Arrays.asList(prev.split("\n")));
            }

            String exported = api.burpSuite().exportProjectOptionsAsJson("proxy.ssl_pass_through");
            String merged = mergeRules(exported, ours, newRules);
            api.burpSuite().importProjectOptionsFromJson(merged);
            prefs.setString(PREF_RULES, String.join("\n", newRules));
            return true;
        } catch (Exception e) {
            log.logToError("Could not update TLS pass-through rules: " + e);
            return false;
        }
    }

    private static final Pattern HOST = Pattern.compile("\"host\"\\s*:\\s*\"((?:[^\"\\\\]|\\\\.)*)\"");

    /** Splices a new "rules" array into Burp's exported ssl_pass_through JSON. */
    static String mergeRules(String json, Set<String> drop, List<String> add) {
        int key = json.indexOf("\"rules\"");
        int open = key < 0 ? -1 : json.indexOf('[', key);
        if (open < 0) {
            throw new IllegalStateException("no rules array in exported options: " + json);
        }
        int close = matching(json, open);

        List<String> kept = new ArrayList<>();
        for (String obj : objects(json.substring(open + 1, close))) {
            Matcher m = HOST.matcher(obj);
            String host = m.find() ? unescape(m.group(1)) : null;
            if (host == null || !drop.contains(host)) {
                kept.add(obj);
            }
        }
        for (String r : add) {
            kept.add("{\"enabled\":true,\"host\":\"" + escape(r) + "\",\"protocol\":\"any\"}");
        }
        return json.substring(0, open + 1) + String.join(",", kept) + json.substring(close);
    }

    /** Index of the bracket/brace closing the one at {@code start}, skipping string contents. */
    private static int matching(String s, int start) {
        int depth = 0;
        boolean str = false;
        for (int i = start; i < s.length(); i++) {
            char c = s.charAt(i);
            if (str) {
                if (c == '\\') i++;
                else if (c == '"') str = false;
            } else if (c == '"') {
                str = true;
            } else if (c == '[' || c == '{') {
                depth++;
            } else if ((c == ']' || c == '}') && --depth == 0) {
                return i;
            }
        }
        throw new IllegalStateException("unbalanced JSON");
    }

    /** Top-level {...} objects inside an array body. */
    private static List<String> objects(String body) {
        List<String> out = new ArrayList<>();
        for (int i = body.indexOf('{'); i >= 0; i = body.indexOf('{', i)) {
            int end = matching(body, i);
            out.add(body.substring(i, end + 1));
            i = end + 1;
        }
        return out;
    }

    private static String escape(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"");
    }

    private static String unescape(String s) {
        return s.replace("\\\"", "\"").replace("\\/", "/").replace("\\\\", "\\");
    }

    // ---------------------------------------------------------------- UI

    private void buildUi(String initialText) {
        JTextArea text = new JTextArea(initialText);
        text.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 13));
        text.setTabSize(4);

        // Apply automatically once typing pauses for a second.
        javax.swing.Timer debounce = new javax.swing.Timer(1000, e -> apply(text.getText()));
        debounce.setRepeats(false);
        text.getDocument().addDocumentListener(new javax.swing.event.DocumentListener() {
            public void insertUpdate(javax.swing.event.DocumentEvent e) { debounce.restart(); }
            public void removeUpdate(javax.swing.event.DocumentEvent e) { debounce.restart(); }
            public void changedUpdate(javax.swing.event.DocumentEvent e) { debounce.restart(); }
        });

        JButton reset = new JButton("Reset to example");
        reset.addActionListener(e -> {
            if (JOptionPane.showConfirmDialog(text, "Replace the config with the example?", "Scope Highlighter",
                    JOptionPane.OK_CANCEL_OPTION) == JOptionPane.OK_OPTION) {
                text.setText(DEFAULT_CONFIG);
            }
        });

        status = new JLabel(" ");
        JPanel bottom = new JPanel(new BorderLayout(8, 0));
        bottom.add(status, BorderLayout.CENTER);
        bottom.add(reset, BorderLayout.EAST);

        JPanel panel = new JPanel(new BorderLayout(8, 8));
        panel.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));
        panel.add(new JScrollPane(text), BorderLayout.CENTER);
        panel.add(bottom, BorderLayout.SOUTH);

        api.userInterface().registerSuiteTab("Scope Highlighter", panel);
    }

    private void setStatus(String msg) {
        if (status != null) {
            SwingUtilities.invokeLater(() -> status.setText(msg));
        }
    }

    // ---------------------------------------------------------------- default config

    static final String DEFAULT_CONFIG = """
# One host or IP per line under each section. Paste freely: URLs, ports, paths
# and "*." prefixes are stripped, so "https://*.example.com:8443/x" -> example.com.
# Subdomains match automatically: "example.com" also matches "api.example.com".
# Lines starting with # or ; are comments.
#
# [scope] entries always win: a [hide] entry that overlaps something in scope
# is NOT hidden.

[scope]
example.com
api.example.com
10.0.0.5
192.168.1.10


[hide]
# Hosts here never show up in Proxy history: Burp TLS pass-through for HTTPS,
# dropped for plain HTTP. Pass-through traffic is not intercepted at all, so
# comment out anything that might matter on a given engagement.
#
# Compiled from vsec7's BurpSuiteSSLPassTrough.json gist, todmephis's FoxyProxy
# Firefox exclusions gist and y0k4i-1337/bpeditor's ssl-pass-through.txt.
# Entries that can easily be real targets (cloudfront.net, githubusercontent.com,
# stripe.com, yahoo.com, twimg.com, ...) were left out on purpose.

# --- Firefox / Mozilla (telemetry, updates, push, captive portal, Pocket) ---
mozilla.com
mozilla.net
mozilla.org
firefox.com
mozaws.net
mozgcp.net
getpocket.com

# --- Google / Chrome / Burp's Chromium (safebrowsing, updates, fonts, analytics) ---
# google.com also hides accounts.google.com: comment it out if the target uses
# "Sign in with Google" and you want to see that flow.
google.com
googleapis.com
gstatic.com
gvt1.com
gvt2.com
pki.goog
google-analytics.com
googletagmanager.com
googletagservices.com
googlesyndication.com
googleadservices.com
doubleclick.net

# --- Microsoft Edge / Windows browser noise (NOT microsoft.com / microsoftonline.com) ---
msedge.net
bing.com
msn.com
edge.microsoft.com
smartscreen.microsoft.com
events.data.microsoft.com

# --- Certificate revocation (OCSP / CRL) ---
digicert.com
lencr.org
sectigo.com
usertrust.com
comodoca.com
globalsign.com
entrust.net

# --- Analytics / session recording / ads ---
hotjar.com
hotjar.io
segment.io
mixpanel.com
facebook.net

# --- Error reporting. Target apps send their own errors here, which can leak
#     DSNs/keys. Comment out if you care. ---
sentry.io
bugsnag.com

# --- Burp itself ---
portswigger.net
""";
}
