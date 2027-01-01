import java.net.CookieManager;
import java.net.CookiePolicy;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Scanner;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * ICEcash consumer flow prototype (Insurance & Licence Renewal) in plain Java.
 *
 *   verify-vehicle -> request OTP -> [user types OTP] -> verify-otp
 *   -> confirm-quote -> [choose type/duration] -> process-payment (optional)
 *
 * No external dependencies. Requires Java 11+.
 *
 * Usage:
 *   java IceCashRenew AFW5432
 */
public class IceCashRenew {

    static final String BASE = "https://core-api.icecash.mobi";
    static final String UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
            + "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36";

    static final Scanner IN = new Scanner(System.in);

    public static void main(String[] args) throws Exception {
        if (args.length < 1) {
            System.out.println("Usage: java IceCashRenew <VRN>");
            return;
        }
        String vrn = args[0].trim().toUpperCase();

        // CookieManager persists the session across every call (this is the OTP binding).
        CookieManager cookies = new CookieManager(null, CookiePolicy.ACCEPT_ALL);
        HttpClient http = HttpClient.newBuilder()
                .cookieHandler(cookies)
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();

        // 1. submit VRN
        String html = post(http, "/mobi/insurance/verify-vehicle",
                Map.of("Verify[VRN]", vrn));
        if (!html.contains("Request OTP")) {
            fail("Unexpected response at verify-vehicle", html);
        }
        System.out.println("[1] VRN accepted: " + (findVehicle(html).isEmpty() ? vrn : findVehicle(html)));
        System.out.println("[2] OTP will be sent to registered mobile " + findMaskedMobile(html));

        // 2. request OTP
        html = get(http, "/mobi/insurance/verify-otp");
        if (!html.contains("Verify OTP")) {
            fail("Unexpected response at request OTP", html);
        }

        // 3. pause for the human
        System.out.print("Enter the OTP from the SMS (4 letters/digits, e.g. A1B2): ");
        String otp = IN.nextLine().trim().toUpperCase();
        if (otp.isEmpty()) {
            System.out.println("No OTP entered.");
            return;
        }

        // 4. verify OTP
        HttpResponse<String> otpResp = postResp(http, "/mobi/insurance/verify-otp", Map.of("Verify[OTP]", otp));
        html = follow(http, otpResp);
        if (!html.contains("Request Quote")) {
            System.out.println("DEBUG status=" + otpResp.statusCode()
                    + " location=" + otpResp.headers().firstValue("Location").orElse("(none)")
                    + " bodyLen=" + html.length());
            System.out.println("DEBUG body: " + html.substring(0, Math.min(600, html.length())));
            fail("OTP rejected or unexpected page", html);
        }
        System.out.println("[3] OTP verified.");

        // The Request Quote page carries the vehicle's current details (insurer, expiry, make & model, type).
        for (String[] d : parseVehicleDetails(html)) {
            System.out.println("    " + d[0] + ": " + d[1]);
        }

        // 5. choose renewal type + duration
        Map<Integer, String> types = new LinkedHashMap<>();
        types.put(1, "Insurance");
        types.put(2, "Insurance + Licensing");
        types.put(3, "Insurance + Licensing + ZBC");
        types.put(4, "Licensing");
        types.put(5, "Licensing + ZBC");

        System.out.println("\nRenewal type:");
        int rtype = pick(types, 2, "Choose 1-5");
        System.out.println("\nDuration:");
        Map<Integer, String> durations = new LinkedHashMap<>();
        for (int m = 4; m <= 12; m++) durations.put(m, m + " months");
        int dur = pick(durations, 4, "Choose 4-12");

        // 6. request quote
        Map<String, String> quoteForm = new LinkedHashMap<>();
        quoteForm.put("Quote[Type]", String.valueOf(rtype));
        quoteForm.put("Quote[Duration]", String.valueOf(dur));
        html = post(http, "/mobi/insurance/confirm-quote", quoteForm);
        if (!html.contains("Confirm Quote") && !html.toLowerCase().contains("quotation details")) {
            fail("Unexpected response at confirm-quote", html);
        }

        String block = parseQuote(html);
        System.out.println("\n[4] QUOTE");
        System.out.println("-".repeat(50));
        System.out.println(block);
        System.out.println("-".repeat(50));
        java.util.List<String[]> items = quoteAmounts(block);
        double itemised = 0;
        double total = -1;
        for (String[] kv : items) {
            System.out.printf("  %-24s %s%n", kv[0], kv[1]);
            double v = parseMoney(kv[1]);
            if (kv[0].equalsIgnoreCase("Total Due")) total = v;
            else if (!kv[0].toLowerCase().contains("total")) itemised += v;
        }
        if (total > 0 && Math.abs(total - itemised) > 0.01) {
            System.out.printf("  %-24s ZWG%.2f  (other, e.g. ZBC radio/TV)%n", "Other charges", total - itemised);
        }

        // 7. payment
        System.out.print("\nProceed to payment? [y/N]: ");
        String ans = IN.nextLine().trim().toLowerCase();
        if (!ans.equals("y") && !ans.equals("yes")) {
            System.out.println("Stopped before payment.");
            return;
        }

        Map<Integer, String> methods = new LinkedHashMap<>();
        methods.put(1, "ecocash");
        methods.put(2, "icecash");
        methods.put(3, "onemoney");
        methods.put(4, "copynpay");
        System.out.println("\nPayment method:");
        System.out.println("   1) EcoCash");
        System.out.println("   2) ICEcash");
        System.out.println("   3) OneMoney");
        System.out.println("   4) Zimswitch Online (card)");
        int mIdx = readInt(1, 4, 1);
        String method = methods.get(mIdx);

        String mobile = "";
        if (!method.equals("copynpay")) {
            System.out.print("Mobile number for payment: ");
            mobile = IN.nextLine().trim();
            if (mobile.isEmpty()) {
                System.out.println("A mobile number is required for " + method);
                return;
            }
        }

        Map<String, String> payForm = new LinkedHashMap<>();
        payForm.put("Payment[PaymentMethod]", method);
        if (!method.equals("copynpay")) payForm.put("Payment[Mobile]", mobile);
        html = post(http, "/mobi/insurance/process-payment", payForm);
        System.out.println("\n[5] PAYMENT RESPONSE");
        System.out.println(stripTags(html).substring(0, Math.min(800, stripTags(html).length())));
    }

    // ---------- HTTP ----------

    static String get(HttpClient http, String path) throws Exception {
        HttpRequest req = HttpRequest.newBuilder(URI.create(BASE + path))
                .header("Accept", "text/html")
                .header("User-Agent", UA)
                .header("Referer", BASE + "/mobi/insurance")
                .GET().build();
        HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
        return resp.body();
    }

    static HttpResponse<String> postResp(HttpClient http, String path, Map<String, String> form) throws Exception {
        String body = form.entrySet().stream()
                .map(e -> URLEncoder.encode(e.getKey(), StandardCharsets.UTF_8) + "="
                        + URLEncoder.encode(e.getValue(), StandardCharsets.UTF_8))
                .collect(Collectors.joining("&"));
        HttpRequest req = HttpRequest.newBuilder(URI.create(BASE + path))
                .header("Accept", "text/html")
                .header("Content-Type", "application/x-www-form-urlencoded")
                .header("User-Agent", UA)
                .header("Origin", BASE)
                .header("Referer", BASE + "/mobi/insurance")
                .POST(HttpRequest.BodyPublishers.ofString(body))
                .build();
        return http.send(req, HttpResponse.BodyHandlers.ofString());
    }

    static String post(HttpClient http, String path, Map<String, String> form) throws Exception {
        HttpResponse<String> resp = postResp(http, path, form);
        return follow(http, resp);
    }

    /** Follow a 3xx Location (relative or absolute) with a GET; return final body. */
    static String follow(HttpClient http, HttpResponse<String> resp) throws Exception {
        int hops = 0;
        while (resp.statusCode() >= 300 && resp.statusCode() < 400 && hops < 5) {
            String loc = resp.headers().firstValue("Location").orElse(null);
            if (loc == null) break;
            URI next = resp.uri().resolve(loc);   // resolves relative Locations
            HttpRequest req = HttpRequest.newBuilder(next)
                    .header("Accept", "text/html")
                    .header("User-Agent", UA)
                    .header("Referer", resp.uri().toString())
                    .GET().build();
            resp = http.send(req, HttpResponse.BodyHandlers.ofString());
            hops++;
        }
        return resp.body();
    }

    // ---------- scraping ----------

    static String stripTags(String html) {
        return html.replaceAll("<[^>]+>", " ")
                .replace("&amp;", "&").replace("&nbsp;", " ")
                .replaceAll("\\s+", " ").trim();
    }

    static String findMaskedMobile(String html) {
        Matcher m = Pattern.compile("263X+[\\dX]*\\d").matcher(html);
        return m.find() ? m.group() : "(unknown)";
    }

    static String findVehicle(String html) {
        Matcher m = Pattern.compile("Vehicle Registration Number\\s*\"?<b>([^<]+)", Pattern.CASE_INSENSITIVE).matcher(html);
        return m.find() ? m.group(1).trim() : "";
    }

    /**
     * The Request Quote page shows the vehicle's current details as
     * {@code <strong>Label:</strong></div><div>Value</div>} pairs inside
     * "Current Details". Returns label/value pairs in page order.
     */
    static java.util.List<String[]> parseVehicleDetails(String html) {
        java.util.List<String[]> out = new java.util.ArrayList<>();
        int start = html.indexOf("Current Details");
        if (start == -1) return out;
        int end = html.indexOf("Please choose renewal type", start);
        String section = end == -1 ? html.substring(start) : html.substring(start, end);
        Matcher m = Pattern.compile("<strong>([^<]+?):</strong>\\s*</div>\\s*<div>([^<]*)</div>").matcher(section);
        while (m.find()) {
            out.add(new String[]{decodeEntities(m.group(1).trim()), decodeEntities(m.group(2).trim())});
        }
        return out;
    }

    static String decodeEntities(String s) {
        return s.replace("&amp;", "&").replace("&nbsp;", " ").replace("&quot;", "\"")
                .replace("&#39;", "'").replace("&lt;", "<").replace("&gt;", ">");
    }

    static String parseQuote(String html) {
        String text = stripTags(html);
        int start = text.indexOf("Please find your quotation details below");
        if (start == -1) start = text.indexOf("Total Due");
        int end = text.indexOf("Please select your payment method");
        if (end == -1 || end < start) end = text.indexOf("Payment Method");
        if (start == -1 || end == -1) return text;
        return text.substring(start, end).trim();
    }

    static java.util.List<String[]> quoteAmounts(String block) {
        java.util.List<String[]> out = new java.util.ArrayList<>();
        Matcher m = Pattern.compile("([A-Za-z][A-Za-z ]+?):\\s*(ZWG[\\d,]+\\.\\d{2}|US\\$[\\d,]+\\.\\d{2})").matcher(block);
        while (m.find()) out.add(new String[]{m.group(1).trim(), m.group(2)});
        return out;
    }

    static double parseMoney(String s) {
        try {
            return Double.parseDouble(s.replaceAll("[^0-9.]", ""));
        } catch (Exception e) {
            return 0;
        }
    }

    // ---------- menu helpers ----------

    static int pick(Map<Integer, String> choices, int def, String prompt) {
        for (Map.Entry<Integer, String> e : choices.entrySet()) {
            System.out.println("   " + e.getKey() + ") " + e.getValue() + (e.getKey() == def ? " *" : ""));
        }
        System.out.print(prompt + " [" + def + "]: ");
        String raw = IN.nextLine().trim();
        if (raw.isEmpty()) return def;
        try {
            int v = Integer.parseInt(raw);
            if (choices.containsKey(v)) return v;
        } catch (NumberFormatException ignored) { }
        System.out.println("   Invalid choice, try again.");
        return pick(choices, def, prompt);
    }

    static int readInt(int lo, int hi, int def) {
        String raw = IN.nextLine().trim();
        if (raw.isEmpty()) return def;
        try {
            int v = Integer.parseInt(raw);
            if (v >= lo && v <= hi) return v;
        } catch (NumberFormatException ignored) { }
        System.out.println("   Invalid choice, try again.");
        return readInt(lo, hi, def);
    }

    static void fail(String msg, String html) {
        System.out.println(msg + ":");
        String t = stripTags(html);
        System.out.println(t.substring(0, Math.min(400, t.length())));
        System.exit(1);
    }
}
