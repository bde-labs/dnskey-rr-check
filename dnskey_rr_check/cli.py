import base64
import sys


NAMES = {
    0: "DELETE", 1: "RSAMD5", 2: "DH", 3: "DSA", 5: "RSASHA1",
    6: "DSA-NSEC3-SHA1", 7: "RSASHA1-NSEC3-SHA1", 8: "RSASHA256",
    10: "RSASHA512", 12: "ECC-GOST", 13: "ECDSAP256SHA256",
    14: "ECDSAP384SHA384", 15: "ED25519", 16: "ED448", 17: "SM2SM3",
    18: "MLDSA44", 19: "MTLMLDSA44", 23: "ECC-GOST12", 252: "INDIRECT",
    253: "PRIVATEDNS", 254: "PRIVATEOID",
}
MNEMONICS = {name: number for number, name in NAMES.items()}


def decimal(token, maximum, width):
    if not 1 <= len(token) <= width or any(c < "0" or c > "9" for c in token):
        return None
    value = int(token)
    return value if value <= maximum else None


def ascii_fold(token):
    return "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in token)


def error(name):
    return 1, "error " + name + "\n", ""


def evaluate_bytes(data):
    if len(data) > 2048:
        return error("too-large")
    if b"\0" in data:
        return error("bad-encoding")
    try:
        line = data.decode("utf-8")
    except UnicodeDecodeError:
        return error("bad-encoding")
    if line.endswith("\r\n"):
        line = line[:-2]
    elif line.endswith(("\r", "\n")):
        line = line[:-1]
    if "\r" in line or "\n" in line:
        return error("extra-line")

    # Split only on the two presentation whitespace characters.
    fields = []
    rest = line.lstrip(" \t")
    for unused in range(4):
        if not rest:
            break
        end = 0
        while end < len(rest) and rest[end] not in " \t":
            end += 1
        fields.append(rest[:end])
        rest = rest[end:].lstrip(" \t")
    if fields and ascii_fold(fields[0]) == "dnskey":
        fields.pop(0)
    # Reconstruct the key from the remaining tokens and the unconsumed text.
    flags = decimal(fields[0], 65535, 5) if fields else None
    if flags is None:
        return error("bad-flags")
    protocol = decimal(fields[1], 999, 3) if len(fields) > 1 else None
    if protocol != 3:
        return error("bad-protocol")
    token = fields[2] if len(fields) > 2 else ""
    algorithm = decimal(token, 255, 3)
    if algorithm is None:
        algorithm = MNEMONICS.get(token)
    if algorithm is None:
        return error("unknown-mnemonic")
    key = (" ".join(fields[3:]) + " " + rest).strip(" \t")
    if key.startswith("(") and key.endswith(")") and key.count("(") == 1 and key.count(")") == 1:
        key = key[1:-1].strip(" \t")
    key = key.replace(" ", "").replace("\t", "")
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    if (not key or len(key) % 4 or any(c not in alphabet + "=" for c in key)
            or len(key) - len(key.rstrip("=")) > 2 or "=" in key.rstrip("=")):
        return error("bad-public-key")
    try:
        decoded = base64.b64decode(key)
    except (ValueError, base64.binascii.Error):
        return error("bad-public-key")
    if not decoded or base64.b64encode(decoded).decode("ascii") != key:
        return error("bad-public-key")

    name = NAMES.get(algorithm, "reserved" if algorithm in (4, 9, 11, 255) or 123 <= algorithm <= 251 else "unassigned")
    lines = ["flags {}".format(flags), "protocol 3", "algorithm {} {}".format(algorithm, name), "key-octets {}".format(len(decoded))]
    if flags == 1:
        lines.append("error sep-without-zone")
    elif flags not in (0, 256, 257):
        lines.append("error reserved-flag")
    status_error = None
    if algorithm in (1, 3, 5, 6, 7, 12):
        status_error = "must-not-sign"
    elif algorithm in (0, 2, 252):
        status_error = "not-zone-signing"
    elif name == "reserved":
        status_error = "reserved-algorithm"
    elif algorithm == 10:
        lines.append("warning not-recommended-sign")
    elif name == "unassigned":
        lines.append("info unknown-algorithm")
    elif algorithm in (253, 254):
        lines.append("info private-algorithm")
    if status_error:
        lines.append("error " + status_error)
    else:
        lengths = {13: 64, 14: 96, 15: 32, 16: 57}
        if algorithm in lengths:
            if len(decoded) != lengths[algorithm]:
                lines.append("error bad-key-length")
        else:
            lines.append("info unchecked-key-length")
    return (1 if any(line.startswith("error ") for line in lines) else 0, "\n".join(lines) + "\n", "")


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    if len(argv) == 1 and argv[0] in ("--help", "-h"):
        sys.stdout.write("usage: dnskey-rr-check <file>\n")
        return 0
    if len(argv) != 1 or not argv[0] or argv[0].startswith("-") or any(c in argv[0] for c in "\n\r\0"):
        sys.stderr.write("dnskey-rr-check: usage error\n")
        return 2
    try:
        with open(argv[0], "rb") as file:
            data = file.read(2049)
    except (OSError, ValueError):
        sys.stderr.write("dnskey-rr-check: unreadable\n")
        return 2
    code, stdout, stderr = evaluate_bytes(data)
    sys.stdout.write(stdout)
    sys.stderr.write(stderr)
    return code


if __name__ == "__main__":
    sys.exit(main())
