#!/usr/bin/env python3
"""
BCBP boarding-pass builder for airsnacks.htb.

The whole difficulty of this parser is that every structured sub-block is
prefixed with a 2-char HEX length indicator. If you change any field you must
recompute the enclosing length(s). This builder does that automatically so you
stop hand-counting bytes.

Layout implemented (IATA BCBP, M1, single leg):

  Mandatory (fixed 60 chars):
    M                     format code            (1)
    1                     number of legs         (1)
    name                  passenger name L-just  (20)
    E                     e-ticket indicator     (1)
    pnr                   operating carrier PNR  (7)
    from                  from airport           (3)
    to                    to airport             (3)
    carrier               operating carrier      (3)
    flight                flight number          (5)
    date                  julian date            (3)
    C                     compartment            (1)
    seat                  seat number            (4)
    seq                   checkin sequence       (5)
    status                passenger status       (1)
    <HEX2>                size of conditional    (2)  <-- auto

  Conditional block (whose size is the HEX2 above):
    >                     version begin          (1)
    8                     version number         (1)
    <HEX2 unique>         size of unique struct  (2)  <-- auto
    <unique fields...>
    <HEX2 repeated>       size of repeated struct(2)  <-- auto
    <repeated fields...>
    <airline individual use>   <-- our injection point, appended raw

Adjust UNIQUE_FIELDS / REPEATED_FIELDS widths to match the real parser if the
error messages point at a specific item. Each entry is (value, width).
"""

def pad(value: str, width: int, right_justify: bool = False) -> str:
    value = str(value)
    if len(value) > width:
        raise ValueError(f"value {value!r} longer than width {width}")
    return value.rjust(width) if right_justify else value.ljust(width)


def hex2(n: int) -> str:
    """2-char uppercase hex length indicator."""
    if n > 0xFF:
        raise ValueError(f"length {n} does not fit in 2 hex chars")
    return format(n, "02X")


# --- Mandatory fields ---------------------------------------------------------
MANDATORY = [
    ("M", 1),            # format code
    ("1", 1),            # number of legs
    ("DOE/JOHN", 20),    # passenger name (left-justified, space padded)
    ("E", 1),            # electronic ticket indicator
    ("ABC123", 7),       # operating carrier PNR
    ("YUL", 3),          # from airport
    ("FRA", 3),          # to airport
    ("AC", 3),           # operating carrier
    ("0834", 5),         # flight number
    ("226", 3),          # julian date
    ("Y", 1),            # compartment / cabin
    ("001A", 4),         # seat number
    ("0025", 5),         # check-in sequence
    ("1", 1),            # passenger status
]

# --- Conditional: unique structured message ----------------------------------
# These are the fields the parser reads inside the unique block. Each is
# individually length-prefixed in strict BCBP, but many parsers read fixed
# widths. Start with fixed widths; tweak to kill ITEM errors.
UNIQUE_FIELDS = [
    ("1", 1),    # passenger description
    ("W", 1),    # source of check-in
    ("W", 1),    # source of boarding pass issuance
    ("6230", 4), # date of issue of boarding pass (julian)
    ("B", 1),    # document type
    ("AC", 3),   # airline designator of boarding pass issuer  (pad to 3)
]

# --- Conditional: repeated structured message --------------------------------
REPEATED_FIELDS = [
    ("001", 3),  # airline numeric code
]


def build(airline_individual_use: str = "") -> str:
    mandatory = "".join(pad(v, w) for v, w in MANDATORY)

    unique = "".join(pad(v, w) for v, w in UNIQUE_FIELDS)
    repeated = "".join(pad(v, w) for v, w in REPEATED_FIELDS)

    unique_block = ">8" + hex2(len(unique)) + unique
    repeated_block = hex2(len(repeated)) + repeated

    # airline individual use is length-prefixed too
    aiu_block = hex2(len(airline_individual_use)) + airline_individual_use

    conditional = unique_block + repeated_block + aiu_block
    cond_size = hex2(len(conditional))

    return mandatory + cond_size + conditional


if __name__ == "__main__":
    import sys
    aiu = sys.argv[1] if len(sys.argv) > 1 else ""
    s = build(aiu)
    print(s)
    print(f"[len={len(s)}]", file=sys.stderr)
