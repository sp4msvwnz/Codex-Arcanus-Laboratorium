
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.StringJoiner;

public class SecurityAnalyzer {

    public static void main(String[] args)
            throws Exception {

        int established = 0;
        int listeners = 0;
        int loopback = 0;

        StringJoiner findings =
            new StringJoiner(",", "[", "]");

        try (BufferedReader reader =
                new BufferedReader(
                    new InputStreamReader(
                        System.in,
                        StandardCharsets.UTF_8))) {

            String line;

            while ((line = reader.readLine()) != null) {

                String[] fields = line.split("\t", -1);

                if (fields.length != 4) {
                    throw new IllegalArgumentException(
                        "Invalid record"
                    );
                }

                int pid = Integer.parseInt(fields[0]);
                String address = fields[1];
                int port = Integer.parseInt(fields[2]);
                String state = fields[3];

                if (pid <= 0 ||
                    port < 0 ||
                    port > 65535 ||
                    address.isEmpty()) {

                    throw new IllegalArgumentException(
                        "Invalid socket"
                    );
                }

                if (state.equals("ESTABLISHED")) {

                    established++;
                    continue;
                }

                if (!state.equals("LISTEN")) {

                    throw new IllegalArgumentException(
                        "Invalid TCP state"
                    );
                }

                listeners++;

                if (address.equals("::1") ||
                    address.startsWith("127.")) {

                    loopback++;
                    continue;
                }

                String rule =
                    address.equals("0.0.0.0") ||
                    address.equals("::")
                    ? "WILDCARD_LISTENER"
                    : "NON_LOOPBACK_LISTENER";

                findings.add(
                    String.format(
                        "{\"pid\":%d,"
                        + "\"port\":%d,"
                        + "\"rule\":\"%s\"}",
                        pid,
                        port,
                        rule
                    )
                );
            }
        }

        System.out.printf(
            "{\"established\":%d,"
            + "\"listeners\":%d,"
            + "\"loopback_listeners\":%d,"
            + "\"findings\":%s}%n",
            established,
            listeners,
            loopback,
            findings
        );
    }
}

