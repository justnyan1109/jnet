#!/usr/bin/env python3
"""Generate ML-DSA verify KAT headers from the ACVP sample vectors."""
import urllib.request

BASE = ("https://raw.githubusercontent.com/itzmeanjan/ml-dsa/master/kats/"
        "ml_dsa_%s_verify.acvp.kat")
PARAMS = {
    "65": ("mldsa65_verify", 1952, 3309),
    "87": ("mldsa87_verify", 2592, 4627),
}


def chunks(value, size=48):
    step = size * 2
    return [value[i:i + step] for i in range(0, len(value), step)]


def load(param):
    text = urllib.request.urlopen(BASE % param).read().decode()
    for block in text.strip().split("\n\n"):
        fields = {}
        for line in block.splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                fields[key.strip()] = value.strip()
        if fields.get("ctx") == "" and fields.get("testPassed") == "True":
            return fields
    return None


def main():
    for param, (prefix, pk_len, sig_len) in PARAMS.items():
        fields = load(param)
        if fields is None:
            print("skip", param, ": no empty-context valid vector")
            continue
        assert len(fields["pkey"]) // 2 == pk_len
        assert len(fields["sig"]) // 2 == sig_len
        out = [
            "/* ML-DSA-%s ACVP sigVer vector with an empty context string."
            % param,
            " * Source: itzmeanjan/ml-dsa kats/ml_dsa_%s_verify.acvp.kat"
            % param,
            " * (NIST ACVP sample vectors). Generated; do not edit by hand. */",
            "#ifndef JNET_TEST_MLDSA%s_VERIFY_KAT_H" % param,
            "#define JNET_TEST_MLDSA%s_VERIFY_KAT_H" % param,
        ]
        for name, key in ((prefix + "_pk", "pkey"),
                          (prefix + "_msg", "msg"),
                          (prefix + "_sig", "sig")):
            out.append("static const char *const %s[] = {" % name)
            out.extend('    "%s",' % part for part in chunks(fields[key]))
            out.append("};")
        out.append("#endif")
        path = "tests/data/mldsa%s_verify_kat.h" % param
        with open(path, "w", encoding="ascii") as fh:
            fh.write("\n".join(out) + "\n")
        print("wrote", path, len(fields["pkey"]) // 2,
              len(fields["msg"]) // 2, len(fields["sig"]) // 2)


if __name__ == "__main__":
    main()
