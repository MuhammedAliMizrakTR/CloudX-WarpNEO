import java.io.IOException;
import java.io.InputStream;
import java.net.URL;
import javax.net.ssl.HttpsURLConnection;

/** Small on-device probe used by the emulator smoke test. */
public final class CloudXTunProbe {
    private CloudXTunProbe() {}

    public static void main(String[] args) throws Exception {
        if (args.length < 2) {
            throw new IllegalArgumentException(
                    "usage: CloudXTunProbe <https-url> <minimum-response-bytes>");
        }

        URL url = new URL(args[0]);
        int minimumBytes = Integer.parseInt(args[1]);
        if (!"https".equalsIgnoreCase(url.getProtocol()) || minimumBytes <= 0) {
            throw new IllegalArgumentException("HTTPS URL and positive byte count required");
        }

        HttpsURLConnection connection = (HttpsURLConnection) url.openConnection();
        connection.setConnectTimeout(15_000);
        connection.setReadTimeout(15_000);
        connection.setInstanceFollowRedirects(true);
        connection.setRequestProperty("User-Agent", "CloudX-Flare-TUN-Smoke/1.0");
        connection.setRequestProperty("Accept", "*/*");
        connection.setRequestProperty("Connection", "close");

        try {
            int status = connection.getResponseCode();
            InputStream stream = status >= 400
                    ? connection.getErrorStream()
                    : connection.getInputStream();
            if (stream == null) {
                throw new IOException("HTTP " + status + " had no response body");
            }

            byte[] buffer = new byte[8192];
            int total = 0;
            try {
                int read;
                while (total < minimumBytes && (read = stream.read(buffer)) != -1) {
                    total += read;
                }
            } finally {
                stream.close();
            }

            if (status < 200 || status >= 400) {
                throw new IOException("unexpected HTTP status " + status);
            }
            if (total < minimumBytes) {
                throw new IOException(
                        "response too small: " + total + " bytes, expected at least " + minimumBytes);
            }
            System.out.println("TUN_HTTPS_OK status=" + status + " bytes=" + total);
        } finally {
            connection.disconnect();
        }
    }
}
