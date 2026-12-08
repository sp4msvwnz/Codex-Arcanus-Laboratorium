
import ssl
import http.client

from dnslib import DNSRecord, QTYPE


HOST = "cloudflare-dns.com"
PORT = 443
ENDPOINT = "/dns-query"

TIMEOUT = 5
MAX_RESPONSE = 65535

CONTENT_TYPE = "application/dns-message"


def create_tls_context():

    context = ssl.create_default_context()

    context.minimum_version = ssl.TLSVersion.TLSv1_2

    return context


def exchange(query):

    """Send a binary DNS query over HTTPS."""

    connection = http.client.HTTPSConnection(
        HOST,
        PORT,
        timeout=TIMEOUT,
        context=create_tls_context()
    )

    try:

        connection.request(
            "POST",
            ENDPOINT,
            body=query.pack(),
            headers={
                "Content-Type": CONTENT_TYPE,
                "Accept": CONTENT_TYPE
            }
        )

        response = connection.getresponse()

        if response.status != 200:

            raise OSError(
                f"DoH HTTP error: {response.status}"
            )

        content_type = response.getheader(
            "Content-Type", ""
        )

        media_type = content_type.split(";")[0]

        if media_type.strip().lower() != CONTENT_TYPE:

            raise ValueError(
                "Unexpected DNS response format"
            )

        payload = response.read(MAX_RESPONSE + 1)

        if not 12 <= len(payload) <= MAX_RESPONSE:

            raise ValueError(
                "Invalid DNS response size"
            )

        return DNSRecord.parse(payload)

    except http.client.HTTPException as error:

        raise OSError(
            "HTTPS transport failure"
        ) from error

    finally:

        connection.close()


def resolve(domain, qtype):

    """Resolve a domain using encrypted DNS."""

    if qtype not in (QTYPE.A, QTYPE.AAAA):

        raise ValueError("Unsupported query type")

    query = DNSRecord.question(
        domain + ".",
        QTYPE[qtype]
    )

    # Recommended by RFC 8484 for DoH.
    query.header.id = 0

    response = exchange(query)

    if (
        response.header.id != query.header.id
        or response.header.qr != 1
        or response.header.opcode != 0
        or len(response.questions) != 1
        or response.q != query.q
        or response.header.tc
    ):

        raise ValueError(
            "Invalid encrypted DNS response"
        )

    return response

