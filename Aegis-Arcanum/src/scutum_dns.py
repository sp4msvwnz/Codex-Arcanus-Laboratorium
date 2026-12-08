
import argparse

from dnslib import (
    DNSRecord,
    DNSHeader,
    QTYPE,
    RCODE,
    RR,
    A,
    AAAA
)

from dnslib.dns import DNSError

from dnslib.server import (
    BaseResolver,
    DNSServer,
    DNSLogger
)

if __package__:
    from .scutum import load_policy, evaluate_domain
else:
    from scutum import load_policy, evaluate_domain


HOST = "127.0.0.1"
PORT = 5300
UPSTREAM = "1.1.1.1"
TIMEOUT = 3


def error_reply(request, code):

    reply = DNSRecord(
        DNSHeader(
            id=request.header.id,
            qr=1,
            aa=0,
            ra=0,
            rd=request.header.rd,
            rcode=code
        )
    )

    if len(request.questions) == 1:
        reply.add_question(request.q)

    return reply


def forward_query(domain, qtype):

    query = DNSRecord.question(
        domain + ".",
        QTYPE[qtype]
    )

    packet = query.send(
        UPSTREAM,
        port=53,
        tcp=True,
        timeout=TIMEOUT
    )

    response = DNSRecord.parse(packet)

    if (
        response.header.id != query.header.id
        or response.header.qr != 1
        or response.header.opcode != 0
        or len(response.questions) != 1
        or response.q != query.q
        or response.header.tc
    ):

        raise ValueError("Invalid upstream response")

    return response


class ScutumResolver(BaseResolver):

    def __init__(self, rules, live=False):

        self.rules = tuple(rules)
        self.live = live

    def resolve(self, request, handler):

        if (
            request.header.qr
            or request.header.opcode != 0
            or len(request.questions) != 1
        ):

            return error_reply(
                request, RCODE.FORMERR
            )

        question = request.q

        if (
            question.qclass != 1
            or question.qtype not in (
                QTYPE.A, QTYPE.AAAA
            )
        ):

            return error_reply(
                request, RCODE.NOTIMP
            )

        try:

            result = evaluate_domain(
                str(question.qname),
                self.rules
            )

        except ValueError:

            return error_reply(
                request, RCODE.REFUSED
            )

        domain = result["domain"]

        if result["decision"] == "WOULD_BLOCK":

            return error_reply(
                request, RCODE.REFUSED
            )

        # Offline laboratory record
        if domain == "example.test":

            reply = request.reply(
                aa=0, ra=0
            )

            address = (
                A("192.0.2.10")
                if question.qtype == QTYPE.A
                else AAAA("2001:db8::10")
            )

            reply.add_answer(
                RR(
                    question.qname,
                    question.qtype,
                    rclass=1,
                    ttl=30,
                    rdata=address
                )
            )

            return reply

        reserved = (
            "local",
            "localhost",
            "internal",
            "test",
            "invalid",
            "example",
            "onion",
            "home.arpa"
        )

        if any(
            domain == suffix
            or domain.endswith("." + suffix)
            for suffix in reserved
        ):

            return error_reply(
                request, RCODE.REFUSED
            )

        if not self.live:

            return error_reply(
                request, RCODE.SERVFAIL
            )

        try:

            response = forward_query(
                domain,
                question.qtype
            )

            response.header.id = request.header.id
            response.header.rd = request.header.rd
            response.header.ad = 0
            response.questions = [question]

            if len(response.pack()) > 512:

                reply = request.reply(
                    aa=0, ra=1
                )

                reply.header.tc = 1

                return reply

            return response

        except (OSError, ValueError, DNSError):

            return error_reply(
                request, RCODE.SERVFAIL
            )


def main():

    parser = argparse.ArgumentParser(
        description="Scutum DNS enforcement"
    )

    parser.add_argument(
        "--live",
        action="store_true",
        help="Forward allowed queries to 1.1.1.1"
    )

    args = parser.parse_args()

    rules = load_policy()

    resolver = ScutumResolver(
        rules,
        live=args.live
    )

    logger = DNSLogger(
        logf=lambda message: None
    )

    server = DNSServer(
        resolver,
        address=HOST,
        port=PORT,
        tcp=False,
        logger=logger
    )

    print("=" * 48)
    print("    AEGIS ARCANUM - SCUTUM ENFORCEMENT")
    print("=" * 48)

    print(f"DNS listener: {HOST}:{PORT}")
    print(f"Policy rules: {len(rules)}")

    print(
        "Mode: LIVE FORWARDING"
        if args.live
        else "Mode: OFFLINE LABORATORY"
    )

    if args.live:
        print(f"Upstream DNS: {UPSTREAM}")
        print("Warning: upstream DNS is unencrypted")

    print("System DNS configuration: Unchanged")
    print("Press CTRL+C to terminate.")

    try:

        server.start()

    except KeyboardInterrupt:

        print("\n[SCUTUM] Enforcement stopped.")

    finally:

        server.server.server_close()


if __name__ == "__main__":
    main()

