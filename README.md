# go-asn1

Compiled ASN.1 specifications as native Go packages with generated marshal/unmarshal codecs.

## Installation

```bash
go get github.com/gomaja/go-asn1@main
```

No releases are published. Depend on the `main` branch and update with
`go get github.com/gomaja/go-asn1@main`. The module requires Go 1.26.9 or
later.

All earlier tagged versions (v0.1.0–v0.4.2) are retracted. The `v0.5.0` tag
exists only to publish that retraction and is retracted too; do not depend on
any tagged version.

## Usage

```go
import "github.com/gomaja/go-asn1/telecom/lte/x2ap"

// Decode an X2AP PDU from APER bytes
var pdu x2ap.X2APPDU
if _, err := pdu.UnmarshalAPER(data); err != nil {
    return err
}

// Re-encode (byte-exact round-trip)
encoded, err := pdu.MarshalAPER()
```

## Codec limits

Generated codecs check the exact permitted lengths of `SIZE` constraints on
encode and decode. PER length fields use the effective constraint: for
`SIZE (1..5 EXCEPT 1)`, lengths 2 through 5 are valid, while the wire length
field uses the pre-exclusion 1 through 5 range (ITU-T X.680 (02/2021)
§51.5.3; X.691 (02/2021) §10.3.21). The compiler rejects legal `SIZE`
intersections at its pycrate frontend and extensible disjoint `SIZE` unions
at PER preflight; neither form is silently widened.

Here, `aper.` and `uper.` refer to each protocol's own runtime package,
for example `telecom/lte/s1ap/runtime/aper` and
`telecom/lte/rrc/runtime/uper`.

Extension-addition bitmaps of 16,384 bits or more require the fragmented form
in X.691 (02/2021) §11.9.3.8. Encode and decode return
`aper.ErrUnsupportedFragmentedNormallySmallLength` or
`uper.ErrUnsupportedFragmentedNormallySmallLength` for that form.

A fresh extension-bearing SEQUENCE or SET emits all n extension-presence
bits, where n is the number of additions in its source version (X.691
(02/2021) §19.7 and its NOTE, §§19.8 and 11.9). A decoded value replays its
received bitmap width, even when another version sent fewer or more bits.
Edits within that boundary retain it; an addition beyond it expands the
bitmap to at least the current source width, preserving unknown additions.
CHOICE extensions have an index instead of this bitmap.

An extensible INTEGER sets its extension bit only for a value outside the
extension root (X.691 (02/2021) §13.1). UPER and APER decoders reject a root
value received in extension form, which cannot be re-encoded as received, as
they already reject the same form of ENUMERATED, CHOICE, collection, string
and BIT STRING or OCTET STRING sizes. An INTEGER constrained only by an
upper bound also rejects a value above that bound. No conforming encoding is
affected.

BER decode depth, element-count, aggregate-work and decimal REAL digit
budgets return `ber.ErrResourceLimit`, distinct from `ber.ErrInvalidValue`.
Decimal REAL digits are unlimited by default. Set
`ber.WithDecodeLimits(ber.DecodeLimits{MaxRealDecimalDigits: 1000})` at a
runtime or generated decoder entry point to cap the combined mantissa and
exponent digits before conversion, including leading zeros. Implicitly
tagged REALs use the same budget. DER validation checks decimal REAL
canonical spelling directly, without big-number conversion.

PER decoding also has operational ceilings for nesting, collection elements,
open-type nesting and total bits examined. A UPER receiver that needs a
larger budget sets individual fields of
`uper.DecodeOptions{Limits: uper.DecodeLimits{MaxWork: 128 << 20}}`, and
`uper.DecodeOptions.Usage` reports one decode's high-water marks. The LPPa,
X2AP and S1AP typed APIs take `aper.WithLimits(aper.Limits{…})` instead, as
their sections below describe. These limits reject excess work with
`aper.ErrResourceLimit` or `uper.ErrResourceLimit` without changing the
X.691 wire rules (ITU-T X.691 (02/2021) §§11.2.2, 11.9.3.8).

### APER character strings and bit strings

In the ALIGNED variant, each character of an IA5String, VisibleString or
PrintableString takes B2 = 8 bits, the smallest power of two not below the
7 bits its alphabet needs (ITU-T X.691 (02/2021) §30.5.2). Earlier releases
used 7 bits, so the APER string IEs were encoded and decoded wrongly: S1AP
`ENBname` and `MMEname`, the S1AP `URI-Address` of TraceActivation extension
325, and the X2AP `URI-Address` of TraceActivation extension 405. A
conforming `ENBname` "ab" (`00806162`) decoded as "0X". These IEs now match
the standard, and encodings of them written by earlier releases no longer
decode. A known-multiplier string is aligned as §§30.5.6 and 30.5.7
require, and NumericString and PER-visible `FROM` alphabets use
canonical-order indexes where §30.5.4 requires them. No release package has
a NumericString or a PER-visible `FROM` alphabet.

A BIT STRING or OCTET STRING whose size is not fixed is octet-aligned in
APER whatever its upper bound, and nothing follows a zero length (§§16.11,
17.8, 11.9.3.3). No release package has a variable-size BIT STRING with an
upper bound of 16 bits or less, or an OCTET STRING of at most 2 octets, so
their wire output is unchanged. In both variants, a root length received in
extension form is rejected on decode (§§16.6, 17.3).

### BER constraints and trace tolerance

The BER packages use three distinct runtimes. In this section, `ber` means
that package's runtime; their options and error types are not
interchangeable:

| Packages | Runtime import | Tolerance option | Constraint error |
|----------|----------------|------------------|------------------|
| SGP.22, SGP.32 | `github.com/gomaja/go-asn1/telecom/esim/runtime/ber` | `WithTolerance` | `*ValidationError` |
| TCAP | `github.com/gomaja/go-asn1/telecom/ss7/tcap/runtime/ber` | `WithTolerance` | `*ValidationError` |
| GSM MAP | `github.com/gomaja/go-asn1/telecom/ss7/gsm_map/runtime/ber` | `WithTolerance` | `*ValidationError` |

Each runtime enforces resolved INTEGER, ENUMERATED, REAL, and `SIZE`
constraints and `FROM` permitted alphabets on BER decode and encode. For
trace inspection, an explicit tolerance option admits representable
out-of-constraint values and records each field path, constraint, and
observed value or length. Pass the option to both decode and encode when
preserving such a value. DER remains strict (ITU-T X.680 (02/2021) §§49–51;
X.690 (02/2021) §§8.1.3, 8.7).

```go
package main

import (
    "log"

    "github.com/gomaja/go-asn1/telecom/ss7/tcap"
    "github.com/gomaja/go-asn1/telecom/ss7/tcap/runtime/ber"
)

func replayBER(wire []byte) ([]byte, error) {
    var value tcap.TCMessage
    var violations ber.ViolationLog
    option := ber.WithTolerance(&violations)
    if err := value.UnmarshalBER(wire, option); err != nil {
        return nil, err
    }
    for _, violation := range violations.Snapshot() {
        if violation.ObservedLength != nil {
            log.Printf("%s: %s, length %d", violation.Path,
                violation.Constraint, *violation.ObservedLength)
        } else {
            log.Printf("%s: %s, value %s", violation.Path,
                violation.Constraint, violation.ObservedValue)
        }
    }
    encoded, err := value.MarshalBER(option)
    violations.Reset()
    return encoded, err
}
```

For a TCAP Begin with an empty `otid`, this example logs `begin.otid: SIZE
(1..4), length 0` and replays the input. TCAP's log also reports tolerated
Q.773 encoding-profile violations; MAP's log also reports its TS 29.002
encoding-profile violations.

Each runtime's `ber.ViolationLog` can be shared across concurrent decodes;
`Snapshot` returns independent records. A report's `Path` is built from the
ASN.1 component identifiers of the source module, with a zero-based
`element[i]` step inside a SEQUENCE OF or SET OF, for example
`subscriberInfo.mnpInfoRes.routeingNumber` or `eplmn-List.element[1]`.
Decoding and tolerant encoding report the same paths, and both record their
violations. Reports are transactional: a call publishes them only when it
succeeds, so a decode or encode that fails after tolerating a violation adds
nothing to the log. For fields represented by `uint64` or `int64`, tolerance
cannot represent a negative BER INTEGER in the unsigned field or a value
wider than the signed field: each runtime returns `ber.ErrInvalidValue`
without substituting raw bytes. Source value `EXCEPT` and collection-element
unions that the frontend cannot resolve remain fail closed (ITU-T X.680
(02/2021) §§49.7, 50–51).

At the root of a value, `Path` is the name of its assignment, for example
`ExternalSignalInfo` or `HLR-List`; at the root of a CHOICE it is the
selected alternative, for example `map-open`. The BER segments of a
constructed string add `child[i]` to the string's path, as in
`AddressString.child[0]` for a root value and `imsi.child[0]` for a
component. `Source` names the module and the assignment that declare the
checked type or component, followed by the component path, for example
`MAP-DialogueInformation.MAP-DialoguePDU.map-open`. Strict and tolerant
decoding, replay, fresh BER encoding and DER encoding report the same `Path`
and `Source`. The `decoding <path>:` and `encoding <path>:` prefixes of
other errors use the same names, for example
`decoding ps-SubscriberState.notProvidedFromSGSNorMME:`, and an error that
names a received type names its assignment, as in
`unknown tag [CONTEXT 9 PRIMITIVE] for PS-SubscriberState CHOICE` or
`ber: decode SubscriberData at offset 0:`. An error about a Go value, such
as a nil receiver, names the Go type. Where the schema gives no name, a
prefix gives BER positions, as `Path` does: `element[i]` for an element of a
root collection, and `child[i]` for an unknown extension addition, for the
contents of an open value, and for the segments of a string, as in
`decoding AddressString.child[0]:`. A prefix is also positional when the
input is not of the decoded type or selects no alternative of a root CHOICE,
and when a component before the failing element is refused even by tolerant
decoding, so that the second decoding that names the failure stops there; a
finding that tolerant decoding accepts does not stop it. A rejected input
larger than 64 KiB is not decoded a second time, so its prefix gives the BER
child position, for example `decoding child[0]:`.

A permitted alphabet (X.680 (02/2021) §51.7) is checked wherever its type is
used: in a SEQUENCE or SET component, a CHOICE alternative, a SEQUENCE OF or
SET OF element and a standalone value. In the release packages it applies to
GSM MAP `Password ::= NumericString (FROM ("0"|"1"|...|"9")) (SIZE (4))`
(3GPP TS 29.002 V19.1.0 §17.7.4) in each MAP version. Earlier releases
checked only its size, so a strict decode of a value whose `Password` is,
for example, `" 000"` now fails with `*mapber.ValidationError`, where
`mapber` is MAP's runtime. MAP's `WithTolerance` option admits it and
records the constraint `FROM permitted alphabet` with the first outside
octet in hexadecimal as the observed value (`0x20`). An unchanged value
re-encodes as received with the tolerance option.

For IA5String, VisibleString, PrintableString and NumericString, `SIZE`
counts octets: each character occupies one octet (X.690 (02/2021) §8.23.5,
Table 3; X.680 (02/2021) §51.5.4). In the eSIM and MAP runtimes, their
character repertoires are enforced on decode and encode (X.680 (02/2021)
§41, Tables 8–10). Strict BER decode and BER/DER encode reject an outside
octet; tolerant BER records its `0xNN` value and retains it for tolerant
replay. UTF8String keeps its code-point SIZE checks. The eSIM and MAP
runtimes reject invalid UTF-8 in strict mode; tolerant decoding records the
invalid octets and preserves them for unchanged replay (X.690 (02/2021)
§8.23.10). TCAP's generated decoders reject an outside octet or invalid
UTF-8 even under tolerance, including inside an open value; TCAP's
tolerance option does not admit them.

A named SEQUENCE OF or SET OF component produces one record per violated
SIZE constraint. Its path uses the ASN.1 component identifiers, such as
`rangingSLPPList` or `areaEventReporting.areaList`, without a Go type suffix.

#### Preserved BER forms and DER

All three runtimes' generated BER decoders use a lighter path for shallow
values with definite lengths and a path that records validated spans for
deeper or indefinite values. Both enforce the same BER rules and decode
limits. The `ber.ForceGeneratedBERLightForTesting` and
`ber.ForceGeneratedBERProofForTesting` options are test controls;
applications do not need to select a path.

The eSIM runtime accepts BER's noncanonical forms in strict mode. TCAP and
MAP additionally enforce their encoding profiles (Q.773 (06/1997) §4.1.1; TS
29.002 V19.1.0 §17.1.1); a form forbidden by the applicable profile requires
tolerance even when it is valid generic BER.

For accepted input, all three runtimes retain received BER bytes only when
an unchanged value would otherwise lose a valid noncanonical form, such as a
constructed string, an indefinite length, a nonminimal length, a
non-normalised REAL, a SET whose components arrived in an order other than
their schema order, or a SET with an unknown component, and, in tolerant
mode, when it carries a tolerated constraint violation. Canonical input
takes no received-byte snapshot: a SET received in schema order keeps no
copy, because a fresh `MarshalBER` writes schema order (X.690 (02/2021)
§8.11.2 leaves the order to the sender). Changing a typed field makes BER
encoding use its current value. Out-of-constraint values still require the
tolerance option when encoding.

In all three runtimes, `ber.WithoutBERReplay()` rebuilds current typed
values recursively, including unchanged children. Opaque contents differ:

- The eSIM runtime used by SGP.22 and SGP.32 refuses present opaque open
  values and unknown extensions, even if their bytes already pass DER checks.
- MAP copies opaque open values and unknown additions that pass the same
  DER element checks as `MarshalDER`, and refuses those needing repair.
- TCAP copies component arguments and parameters, and the open values of
  its ROS `Bind` and `Unbind`, that pass its generic DER payload checks, and
  refuses those needing repair. A dialogue portion rebuilds a recognized
  dialogue APDU; for an unrecognized syntax, it encodes the EXTERNAL with
  `EncodeExternalDER`, accepting an opaque `single-ASN1-type` only if its
  element passes DER checks.

These opaque checks cannot certify unknown IMPLICIT types, foreign DEFAULTs
or schema-specific SET ordering. The option alone does not make all typed
output DER or guarantee a protocol-specific transfer profile (X.690
(02/2021) §§8.1.3, 8.7.3, 10–11). In each runtime the default retains exact
replay of unchanged accepted BER, with tolerance still required for a
violating value.

When a field in an aggregate changes, the encoder compares each child with
the child at the same encoded position in the received value. A child proved
unchanged can keep its received IMPLICIT tag and nonminimal or indefinite
length. If a comparison cannot prove equality, the encoder compares fresh
encodings before replaying the child. Changing component presence or the
selected CHOICE alternative can require a fresh enclosing encoding
(ITU-T X.690 (02/2021) §§8.1.1–8.1.3, 8.9.2–8.9.3, 8.13–8.14).

Generated BER and DER encoders append nested values into a growing buffer
within each package instead of repeatedly copying the accumulated prefix.
Imported values cross the package boundary through their public marshal
methods. BER replay and DER validation remain subject to the rules described
here (ITU-T X.690 (02/2021) §§8.1.3, 10.1).

`MarshalDER` encodes typed values in DER form and never re-emits preserved
BER bytes: REAL values take their distinguished form, SET components are
sorted, a SEQUENCE or SET component equal to its `DEFAULT` is omitted, and a
named BIT STRING loses its trailing zero bits (ITU-T X.690 (02/2021) §8.5.7
NOTE 1, §§10.3, 11.2.2, 11.3.1, 11.5). The named BIT STRING rule changes the
DER of such values in GSM MAP, TCAP (`protocol-version`), SGP.22 and SGP.32
when they end in zero bits. When decoding, trailing zero bits of a named BIT
STRING may be added or removed to meet its `SIZE` bounds while keeping every
set value bit (X.680 (02/2021) §22.7); unchanged BER still replays its
received form. For opaque open values and unknown additions, all three
packages' DER encoders copy only elements that pass generic DER checks and
refuse ones needing schema-dependent repair; they do not canonicalize the
foreign value. An unchanged valid BER REAL whose normalized exponent cannot
fit the 255-octet encoding limit can still be re-encoded as BER;
`MarshalDER` returns `ber.ErrInvalidValue` (X.690 §§8.5.7.4, 11.3.1).

Named BIT STRING types expose Go constants for their bit positions. For
example, `sgp22.UICCCapabilityContactlessSupport` is position zero and can be
passed to `UICCCapability.Has`. Position zero is the leading bit; subsequent
positions follow in order (ITU-T X.680 (02/2021) §22.4). DER omits trailing
zero bits of a named BIT STRING (ITU-T X.690 (02/2021) §11.2.2).

SGP.22 and SGP.32 `PEDefinitions` use the [Trusted Connectivity Alliance
eUICC Profile Package V3.4.1 module](https://trustedconnectivityalliance.org/wp-content/uploads/2025/03/Profile-interoperability-technical-specification_V3.4.1.zip).
`UICCCapabilityUsatAppPairing` is bit 39 in that module and in the
specification's §8.2.2;
Annex F §14.8 prints bit 35, which the module assigns to `gbauApi`. Use the
generated bit constants when inspecting a `UICCCapability` value.

A SEQUENCE OF or SET OF whose element type carries its own tag, IMPLICIT or
EXPLICIT, directly or through a tagged type reference, decodes and encodes
each element with that effective tag (ITU-T X.680 (02/2021) §31; X.690
(02/2021) §§8.10, 8.12, 8.14). This is what makes the tagged segment lists of
the SGP.22 and SGP.32 `BoundProfilePackage` decode; earlier releases checked
the element type's universal tag instead and could not decode a
`BoundProfilePackage`.

An OPTIONAL or DEFAULT component whose type is a reference to a tagged type
is recognised by that type's own tag, IMPLICIT or EXPLICIT, as is a tagged
aggregate assignment (ITU-T X.680 (02/2021) §31; X.690 (02/2021) §8.14).
Earlier releases expected the underlying type's tag, so SGP.32
`InitiateAuthenticationRequestEsipa.euiccInfo1` (a reference to
`[32] SEQUENCE`) decoded as absent, and the PKIX `country-name` and
`administration-domain-name` of `BuiltInStandardAttributes` (each an
`[APPLICATION n]` CHOICE) failed to decode in SGP.22 and SGP.32. An EXPLICIT
tag on an inline SET or SEQUENCE type is encoded and decoded as well; no
release package has one.

The `cancelSessionResponse` component of `CancelSessionRequestEs9` in SGP.22
and SGP.32, and of `CancelSessionRequestEsipa` in SGP.32, has the automatic
tag `[1]` over `CancelSessionResponse ::= [65] CHOICE`. X.680 (02/2021)
§§25.10, 31.2.7 make that tag implicit, `a1 03 81 01 05` for
`cancelSessionResponseError` 5. GSMA SGP.22 v2.7 Table 45 NOTE 1 and SGP.32
v1.3 Table 27 NOTE 1 require the field to carry an encoded
`CancelSessionResponse` data object, the `BF41` TLV, which is the explicit
form `a1 06 bf41 03 81 01 05` (go-asn1#89). Both forms are in use, so the
three components are sent explicit, as before, in BER and DER, for a new or
an edited value. Decoders accept both forms, and an unchanged decoded value
re-encodes in the form it arrived in.

Constraint tolerance does not admit the following malformed structures. All
three runtimes reject them in strict and tolerant modes:

- INTEGER and ENUMERATED encodings with redundant sign octets, including
  under implicit tags, with `ber.ErrInvalidValue` (X.690 §§8.3.2, 8.4);
- a constructed NULL, including under an implicit tag (X.690 §8.8.1);
- any component encoding inside MAP's non-extensible empty SEQUENCEs
  `LCSDLRSPPTransportRes` and `LCSULRSPPTransportRes`, with
  `ber.ErrUnexpectedElement` (X.690 §§8.9.2, 8.11.2). SGP.22, SGP.32 and
  TCAP have no non-extensible empty aggregate. Extensible empty types in
  SGP.22, SGP.32 and MAP keep their extensions;
- octets after the base encoding inside an EXPLICIT tag, with
  `ber.ErrExtraData` in the eSIM runtime or `ber.ErrUnexpectedElement`
  in TCAP and MAP: the contents of an explicitly tagged value are exactly
  one complete encoding (X.690 §8.14.3). Earlier releases accepted and
  dropped them, for example after the application-context-name of a TCAP
  `AARQ-apdu`.

#### Unknown SEQUENCE extensions

In the eSIM and MAP runtimes, an extensible SEQUENCE keeps the TLVs that
follow its known components in `ExtData_` and re-encodes them as received.
The first of them cannot carry the tag of a component in the trailing run of
OPTIONAL or DEFAULT components of the known type, taking the root and the
known additions in textual order: ITU-T X.680 (02/2021) §§25.6.1, 25.6.3 and
52.7.3 NOTE b) keep an unknown addition distinct from those tags. Such a TLV
is a known component sent out of order or twice (X.690 (02/2021) §§8.9.2,
8.9.3), and strict decoding now rejects it with `ber.ErrInvalidTag` in the
eSIM runtime and `ber.ErrUnexpectedElement` in MAP; earlier releases kept
it silently as an unknown extension. For example, every root component of TS
24.080 `NotifySS-Arg` is OPTIONAL, so `3006840100810100` (`ss-Status [4]`
before `ss-Code [1]`) and `3006810100810101` (`ss-Code` twice) are rejected,
while `3006810100840100` decodes. The tolerance option admits the TLV and
records it under a path ending in `ExtData_[0]`, with the constraint
`SEQUENCE component order (X.690 (02/2021) §§8.9.2–8.9.3)` and the tag, for
example `[CONTEXT 1 PRIMITIVE]`, as the observed value. BER and DER encoders
also refuse a first unknown extension TLV carrying a tag from that trailing
OPTIONAL/DEFAULT run, even when the known component is absent. Tolerant BER
encoding records the violation instead. A value decoded with a tolerated
first-extension violation re-encodes as received only with the tolerance
option; strict encoding rejects it.

The released SGP.22, SGP.32, TCAP and MAP packages have no extensible SET
type. X.680 (02/2021) §§27.3, 52.7.1–52.7.3 requires an unknown addition
of an extensible SET to have a tag distinct from every known component.

The SEQUENCE check applies to the first unknown TLV only, and only to that
trailing run. Additions may reuse a mandatory component's tag, and any tag
may follow an unknown addition. For example, current `MTForwardSMArg`
accepts an unknown context-specific [5] after its known fields: [5] is an
alternative of its mandatory `sm-RP-DA` and `sm-RP-OA`, outside the trailing
OPTIONAL run (TS 29.002 V19.1.0 §17.7.6). A later [0] stays with that unknown
tail rather than becoming `smsOverIP-OnlyIndicator`. Similarly,
`RequestedInfo` retains a future [13] followed by [8] as unknown TLVs
(TS 29.002 V19.1.0 §17.7.1).

#### Unknown CHOICE extensions

In SGP.22 and SGP.32, an extensible BER CHOICE can retain an alternative
absent from its compiled schema. `UnknownExtension.Element` holds a copy of
the complete received BER element, including its identifier, length,
contents and any end-of-contents octets. `MarshalBER` reproduces it;
`MarshalDER` accepts it only when the complete element is valid DER (ITU-T
X.690 (02/2021) §§8.1.1, 8.13, 10–11).

A fresh value may set `UnknownExtension` if it selects no known alternative
and the element does not reuse a known alternative's tag. At the CHOICE's
position, the unknown tag must also be distinct from a preceding OPTIONAL or
DEFAULT component, even when that component is absent, and from every other
reachable sibling. A known tag with the wrong primitive or constructed form
is rejected as malformed rather than treated as an unknown alternative
(ITU-T X.680 (02/2021) §§25.6.1, 25.7, 29.3, 52.7.3; X.690 (02/2021)
§§8.1.2.2–8.1.2.5, 8.13).

### GSM MAP package migration

The previously published package put every GSM MAP module in
`github.com/gomaja/go-asn1/telecom/ss7/gsm_map`. This regeneration compiles
43 official ASN.1 modules into 15 packages. The current MAP and
supplementary-service modules remain in the root. Shared dependencies use
these import paths:

| Import path | ASN.1 modules | Official source |
| --- | --- | --- |
| `github.com/gomaja/go-asn1/telecom/ss7/gsm_map/etr091_mobiledomaindefinitions` | MobileDomainDefinitions | ETSI ETR 091 |
| `github.com/gomaja/go-asn1/telecom/ss7/gsm_map` | MAP-ApplicationContexts, MAP-BS-Code, MAP-CH-DataTypes, MAP-CallHandlingOperations, MAP-CommonDataTypes, MAP-DialogueInformation, MAP-ER-DataTypes, MAP-Errors, MAP-ExtensionDataTypes, MAP-GR-DataTypes, MAP-Group-Call-Operations, MAP-LCS-DataTypes, MAP-LocationServiceOperations, MAP-MS-DataTypes, MAP-MobileServiceOperations, MAP-OM-DataTypes, MAP-OperationAndMaintenanceOperations, MAP-Protocol, MAP-SM-DataTypes, MAP-SS-Code, MAP-SS-DataTypes, MAP-ShortMessageServiceOperations, MAP-SupplementaryServiceOperations, MAP-TS-Code, SS-DataTypes, SS-Errors, SS-Operations | 3GPP TS 24.080 V19.4.0; 3GPP TS 29.002 V19.1.0 (module version 22) |
| `github.com/gomaja/go-asn1/telecom/ss7/gsm_map/ros` | Remote-Operations-Generic-ROS-PDUs, Remote-Operations-Information-Objects, Remote-Operations-Useful-Definitions | ITU-T X.880 Technical Corrigendum 1 |
| `github.com/gomaja/go-asn1/telecom/ss7/gsm_map/v21_map_bs_code` | MAP-BS-Code | Official version-21 MAP modules imported by TS 24.080 SS-DataTypes |
| `github.com/gomaja/go-asn1/telecom/ss7/gsm_map/v21_map_commondatatypes` | MAP-CommonDataTypes | Official version-21 MAP modules imported by TS 24.080 SS-DataTypes |
| `github.com/gomaja/go-asn1/telecom/ss7/gsm_map/v21_map_er_datatypes` | MAP-ER-DataTypes | Official version-21 MAP modules imported by TS 24.080 SS-DataTypes |
| `github.com/gomaja/go-asn1/telecom/ss7/gsm_map/v21_map_errors` | MAP-Errors | Official version-21 MAP modules imported by TS 24.080 SS-DataTypes |
| `github.com/gomaja/go-asn1/telecom/ss7/gsm_map/v21_map_extensiondatatypes` | MAP-ExtensionDataTypes | Official version-21 MAP modules imported by TS 24.080 SS-DataTypes |
| `github.com/gomaja/go-asn1/telecom/ss7/gsm_map/v21_map_lcs_datatypes` | MAP-LCS-DataTypes | Official version-21 MAP modules imported by TS 24.080 SS-DataTypes |
| `github.com/gomaja/go-asn1/telecom/ss7/gsm_map/v21_map_ms_datatypes` | MAP-MS-DataTypes | Official version-21 MAP modules imported by TS 24.080 SS-DataTypes |
| `github.com/gomaja/go-asn1/telecom/ss7/gsm_map/v21_map_om_datatypes` | MAP-OM-DataTypes | Official version-21 MAP modules imported by TS 24.080 SS-DataTypes |
| `github.com/gomaja/go-asn1/telecom/ss7/gsm_map/v21_map_sm_datatypes` | MAP-SM-DataTypes | Official version-21 MAP modules imported by TS 24.080 SS-DataTypes |
| `github.com/gomaja/go-asn1/telecom/ss7/gsm_map/v21_map_ss_code` | MAP-SS-Code | Official version-21 MAP modules imported by TS 24.080 SS-DataTypes |
| `github.com/gomaja/go-asn1/telecom/ss7/gsm_map/v21_map_ss_datatypes` | MAP-SS-DataTypes | Official version-21 MAP modules imported by TS 24.080 SS-DataTypes |
| `github.com/gomaja/go-asn1/telecom/ss7/gsm_map/v21_map_ts_code` | MAP-TS-Code | Official version-21 MAP modules imported by TS 24.080 SS-DataTypes |

Package placement follows each definitive module identity, including its
assigned identifier, rather than its unqualified module name (ITU-T X.680
(02/2021) §13.16). The 24 TS 29.002 modules and three TS 24.080 modules stay
in the root; the three ROS modules share `gsm_map/ros`. Each version-21 MAP
module and the ETR 091 module has its own dependency package. The shared ROS
package is named `ros`; version-21 MAP package names use `v21_` followed by
the lowercased module name with punctuation replaced by underscores, and
the ETR 091 package is named `etr091_mobiledomaindefinitions`.
Version 21 denotes the MAP module OID version,
not the 3GPP release number. The 89 SS-DataTypes fields imported from MAP use
concrete types from `v21_*`: SS-DataTypes assigns version-21 identifiers in
its IMPORTS clause, so the current version-22 types cannot replace them
(X.680 §13.16).

Imports and identifier spellings may both change. For example, the former
flat `SSCode3` is now `v21_map_ss_code.SSSSCode`, `SSStatus3` is
`v21_map_ss_datatypes.SSSSStatus`, and `PWRegistrationFailureCause3` is
`v21_map_er_datatypes.ERPWRegistrationFailureCause`. Their standalone codec
functions move with them. A standalone codec's `BERValue[T]` holder belongs
to that same package. ROS declarations move to `ros`; MobileDomainDefinitions
moves to `etr091_mobiledomaindefinitions`. Current root `MAPOperationCode`,
`MAPErrorCode`, `SSOperationCode` and `SSErrorCode` remain separate,
source-derived catalogues.

Removed modules are the Wireshark-only `DummyMAP`, `EricssonMAP` and
`NokiaMAP-Extensions`, and the historical MAP versions 10, 11, 13 and 15
that only those modules imported. Version 10 came from 3GPP TS 29.002
V7.4.0; versions 11, 13 and 15 came from Wireshark snapshots. Their root
types and codecs are absent, including `gsm_map.RequestedInfo6` and the
version-15 `gsm_map.SMMTForwardSMArg`. The local code helpers
`LocalErrorCode`, `LocalOperationCode` and their `String` methods are not
emitted. There are no aliases or compatibility wrappers. Use an official
module with the identity required by the protocol; a similarly named
current type is not a blanket substitute for a removed historical type.

Four removed root type spellings are reused for version-21 declarations in
dependency packages. These are different definitive module identities:

| Spelling | Flat package at `d77484b` | Current declaration |
| --- | --- | --- |
| `SMMTForwardSMArg` | `gsm_map.SMMTForwardSMArg`: MAP-SM-DataTypes version 15, `MT-ForwardSM-Arg`, with its last known field `CorrelationID` | `v21_map_sm_datatypes.SMMTForwardSMArg`: MAP-SM-DataTypes version 21, `MT-ForwardSM-Arg`, also with `MaximumRetransmissionTime`, `SmsGmscAddress` and `SmsGmscDiameterAddress` |
| `SSSSCode` | `gsm_map.SSSSCode`: MAP-SS-Code version 11, `SS-Code` | `v21_map_ss_code.SSSSCode`: MAP-SS-Code version 21, `SS-Code` |
| `SSSSStatus` | `gsm_map.SSSSStatus`: MAP-SS-DataTypes version 11, `SS-Status` | `v21_map_ss_datatypes.SSSSStatus`: MAP-SS-DataTypes version 21, `SS-Status` |
| `ERPWRegistrationFailureCause` | `gsm_map.ERPWRegistrationFailureCause`: MAP-ER-DataTypes version 11, `PW-RegistrationFailureCause` | `v21_map_er_datatypes.ERPWRegistrationFailureCause`: MAP-ER-DataTypes version 21, `PW-RegistrationFailureCause` |

**Changed meaning under an unchanged root spelling:** `gsm_map.LocationInfo`
was DummyMAP's CHOICE; it is now SS-DataTypes' BIT STRING. The same official
BIT STRING was previously `gsm_map.DataTypesLocationInfo`, whose old
spelling is removed. Update both constructions and interpretation when
migrating. This is the only surviving root export whose ASN.1 origin changes.

The verbatim official MAP-CommonDataTypes comments cite RFC 3588, which
[RFC 6733](https://www.rfc-editor.org/rfc/rfc6733.html) obsoletes; the
DiameterIdentity types remain OCTET STRING, so the codec is unaffected.

#### MAP-owned runtime

MAP and all its dependency packages use their own runtime:
`github.com/gomaja/go-asn1/telecom/ss7/gsm_map/runtime` and its `ber` and
`tag` subpackages. Import those packages for MAP options, BIT STRINGs,
object identifiers and raw values. Values from another protocol's runtime
have a different Go type identity.

| Former root selector | MAP selector (with `mapber` imported below) |
| --- | --- |
| `ber.ConstraintError` | `mapber.ValidationError` |
| `ber.ConstraintViolation` | `mapber.Violation` |
| `ber.WithConstraintTolerance` | `mapber.WithTolerance` |
| `ber.DecodeOption`, `ber.EncodeOption`, `ber.ViolationLog` | Same names under `mapber` |
| `ber.WithoutBERReplay` | `mapber.WithoutBERReplay` |

Strict decoding and encoding enforce the source constraints. Decode constraint failures
wrap `*mapber.ValidationError` in `*mapber.ElementError`; use `errors.As`
to inspect the rule, source, path and original-input location. Tolerance
requires an explicit report sink on both decode and violating replay encode.

```go
import (
    "github.com/gomaja/go-asn1/telecom/ss7/gsm_map"
    mapber "github.com/gomaja/go-asn1/telecom/ss7/gsm_map/runtime/ber"
)

func replayMAP(wire []byte) ([]byte, []mapber.Violation, error) {
    var value gsm_map.PDPContextInfo
    var reports mapber.ViolationLog
    option := mapber.WithTolerance(&reports)
    if err := value.UnmarshalBER(wire, option); err != nil {
        return nil, nil, err
    }
    decodedReports := reports.Snapshot()
    reports.Reset()
    encoded, err := value.MarshalBER(option)
    return encoded, append(decodedReports, reports.Snapshot()...), err
}
```

Received-form `Indef_` and BOOLEAN `Raw_` fields are private. Unchanged
values replay their received bytes; use encoder options to choose a fresh
form. `ExtCount_`, `ExtPresent_` and `ExtData_` still carry unknown additions.
`MarshalBER(mapber.WithoutBERReplay())` rebuilds typed fields and accepts
canonical opaque additions and open values that `MarshalDER` accepts,
including an unknown `[30]` addition and a private NULL (#156). It refuses
opaque elements requiring schema-dependent canonicalization. This checks
visible framing and universal-tag rules; it cannot certify an unknown
IMPLICIT type, a foreign DEFAULT or schema-specific SET ordering (ITU-T
X.690 (02/2021) §§10–11).

MAP's codecs enforce the TS 29.002 V19.1.0 §17.1.1 encoding profile at
MAP protocol positions; supplementary-service and ROS values retain their
applicable BER rules. The MAP package also provides named-bit builders and
operation/context descriptors. Procedure and application-context checks
belong to wrappers.

#### Standalone operation and error values

Types in `telecom/ss7/gsm_map` and its subpackages that are used directly as an operation
argument or result, or as an error parameter (ITU-T X.880 (07/1994)
§§8.2.2, 8.2.5, 8.3.2), and that are not a SEQUENCE, SET or CHOICE have
standalone functions:
`UnmarshalBER<Type>`, `MarshalBER<Type>` and `MarshalDER<Type>`. They cover
`ISDNAddressString` and `IMSI` (`sendIMSI`), `SSCode` and `Password`
(`registerPassword`), `GuidanceInfo` (`getPassword`), `SSUserData`
(`processUnstructuredSS-Data`), `SSStatus` (`ss-ErrorStatus`) and
`PWRegistrationFailureCause` (`pw-RegistrationFailure`), plus `v21_map_ss_datatypes.SSSSStatus`
and `v21_map_er_datatypes.ERPWRegistrationFailureCause` from the historical MAP modules (see the
package migration above). Earlier releases generated these types only as Go aliases or named
scalars, with no codec. `processUnstructuredSS-Data`, using the `SSUserData`
role, is an SS-Operations operation defined by TS 24.080 V19.4.0 §4.2.

The functions take the package's `BERValue[T]` holder: `Value` is the typed
value, and private fields keep a received non-canonical encoding for
byte-exact replay until `Value` changes. They check the same tag,
constraints, permitted alphabet and options as a component of that type, and
`MarshalDER<Type>` writes the canonical form.

```go
package main

import (
    "github.com/gomaja/go-asn1/telecom/ss7/gsm_map"
)

// Decodes the getPassword result 120430303030 ("0000") and builds a new one.
func passwordResult(wire []byte) (string, []byte, error) {
    decoded, err := gsm_map.UnmarshalBERPassword(wire)
    if err != nil {
        return "", nil, err
    }
    fresh, err := gsm_map.MarshalDERPassword(&gsm_map.BERValue[gsm_map.Password]{Value: "1234"})
    return decoded.Value, fresh, err
}
```

#### Time values

UTCTime and GeneralizedTime fields are `runtime.UTCTime` and
`runtime.GeneralizedTime`, held by pointer when OPTIONAL. A value holds the
validated lexical form it was decoded or parsed from, so every form of ITU-T
X.680 (02/2021) §46.3 and §47.3 decodes: hour or minute accuracy, fractions
of the last unit to any number of digits, comma or full stop, a local time
with no differential, and `+hh` or `+hhmm` differentials. Build values with
`runtime.ParseUTCTime`, `runtime.ParseGeneralizedTime`,
`runtime.UTCTimeFromTime` or `runtime.GeneralizedTimeFromTime`; the last two
produce the canonical form. The zero value means "not set", and every encoder
rejects it with `runtime.ErrTimeNotSet`.

- **BER** writes the lexical form verbatim, so an unchanged value re-encodes
  byte for byte (X.690 (02/2021) §8.25). A constructed time encoding is kept
  by the preserved BER bytes of the enclosing value until that value changes.
- **DER and PER** compute the X.690 (02/2021) §11.7/§11.8 form exactly: UTC
  with `Z`, seconds present, a full stop and no trailing fraction zeros, so
  `"2026010112,5Z"` becomes `"20260101123000Z"` and `"8201020700-0500"`
  becomes `"820102120000Z"`. X.691 (02/2021) §10.6.5 applies the same form
  to PER. A local time of day, or a value whose UTC equivalent falls outside
  the type's years, has no such form: `MarshalDER`, the PER encoders,
  `ber.EncodeUTCTimeDER`, `ber.EncodeGeneralizedTimeDER` and `Canonical`
  return `runtime.ErrNoCanonicalTime`, wrapped in `ber.ErrInvalidValue` or
  `aper.ErrInvalidValue` or `uper.ErrInvalidValue`. PER decoding accepts only
  the canonical form.
- **Instants.** `Time()` returns the instant, in UTC for `Z` and in a fixed
  zone for a differential. A local time of day fixes no instant: `Time()`
  returns `runtime.ErrLocalTime`, and `TimeIn(loc)` reads it as a wall-clock
  time in `loc`. Digits finer than a nanosecond are truncated in `Time()` and
  kept in the value.
- **Century.** UTCTime reads `YY` with the RFC 5280 §4.1.2.5.1 window, 50–99
  as 1950–1999 and 00–49 as 2000–2049, in every package, including LPP and
  UMTS RRC; X.680 §47.3 defines no century. RFC 5280 §4.1.2.5 requires
  GeneralizedTime for certificate validity dates in 2050 or later, and
  `UTCTimeFromTime` returns `runtime.ErrTimeRange` outside the window.
  RFC 5280 §4.1.2.5.2 also forbids fractional seconds in certificates.
- **Comparison.** `==` compares the spelling. `Equal` compares the abstract
  value: it ignores the decimal sign and the spelling of a whole-hour
  differential (X.690 §11.9.1 a), b)) but not the accuracy or the zone kind
  (X.680 §46.3 NOTE 3).
- **JSON** and text carry the exact lexical string, for example
  `"NotBefore":"19920722132100.30"`; an unset required field is `""`.
  RFC 3339 input is rejected with `runtime.ErrTimeSyntax`.

### GSM MAP Phase 2 source edition

`github.com/gomaja/go-asn1/telecom/ss7/gsm_map/gsm0902_v4_19_1` holds the
codecs of GSM 09.02 V4.19.1 (ETS 300 599 edition 9, December 2000), the final
Phase 2 edition, which MAP application contexts of version 2 use. It exposes
the edition's 156 named types and the one imported ETR 091 type through typed
fields, and its native catalogue keeps all 46 operations and 38 errors: each
code with its ARGUMENT, RESULT or PARAMETER type, its ERRORS and LINKED
lists, and an absent RESULT kept apart from an empty one (Q.773 (06/1997)
§3.1). The package holds codecs only. Dialogue and procedure state stay with
the wrapper.

A wrapper chooses this package from the dialogue's application context:
version 2 selects it, and the operation code then selects the argument, result
or error parameter. An operation code alone does not identify the edition.

Some source comments restrict a field or an alternative to a version. For
example, `AbsentSubscriber`'s BOOLEAN parameter `mwd-Set` carries
`-- OA>1 mwd-Set must be absent in version greater 1`. These are procedure
rules, so the codecs follow the grammar and leave them to the wrapper. The
package's `VERSION-COMMENTS.json` lists all 123 of them, each with its ASN.1
module and its line range in the official `ASN.1.txt` of the 3GPP archive
`0902-4j1.zip`.

Strict decoding applies the edition's BER profile, GSM 09.02 V4.19.1
§14.1.1: short definite lengths below 128, long-form lengths in the fewest
octets, primitive OCTET STRING and BIT STRING, and empty constructors where
the type allows them. MAP's `WithTolerance` option admits a representable
deviation and records it. Pass the option to both decode and encode to
replay such a value as received. Fresh encoding checks the source
constraints.

`ODB-GeneralData` (`SIZE (6)`), `ODB-HPLMN-Data` (`SIZE (4)`) and
`MW-Status` (`SIZE (6)`) keep their exact bit counts. X.208 (11/1988) §17.10
leaves the significance of trailing 0 bits to the use of the notation, and
nothing in the modules makes them insignificant; §§37.4.3–37.4.4 count SIZE
in bits, and X.209 (11/1988) §11.2 transfers the value's bits. Strict decoding
refuses another bit count, tolerant decoding keeps the bits and records the
size finding, and encoding refuses a value of another length. The
trailing-zero rule of X.680 (02/2021) §22.7 and X.690 (02/2021) §8.6.2.4,
which the TS 29.002 package applies, is not among this edition's references.

The locked `ASN.1.txt` keeps its original bytes. One approved reading
applies when parsing: in `MAP-SupplementaryServiceOperations`, the bare line
`10 min (for MSC/VLR)` after `UnstructuredSS-Request ::= OPERATION --Timer ml
(for MS)` is read as the rest of that timer comment. Timers carry no codec
content.

Fifty-four extensible types keep unknown additions as complete TLVs
(V4.19.1 §14.1.4). Those additions are retained, not typed. OCTET STRING
fields carry their source bytes, and protocols carried inside them need their
own codecs.

The package's generated diagnostics cite X.208 and X.209 (11/1988), which
GSM 09.02 V4.19.1 §14.1 and its references [93] and [94] name. A SIZE check
cites X.208 §37.4, and the exact bit counts above cite the BIT STRING
clauses. Two kinds of rule keep their 2021 citations, as the package
documentation explains. The rules that follow from the extension marker,
which §14.1.4 takes from ISO 8824-1/PDAM 3.2 and X.208 does not have, cite
X.680 and X.690 (02/2021). The IA5String escape-sequence rule cites X.690
(02/2021) §8.23.5.3, which states the rule of X.209 (11/1988) §23.5.3,
because the MAP runtime selects its handling by that citation. The
MAP runtime keeps its 2021 citations, DER included; the package
documentation gives the 1988 clause of each, or the reason there is none.

This is a historical edition by design. ITU-T withdrew X.208 and X.209 on
30 October 2002 in favour of X.680–X.683 and X.690, and the edition keeps
the 1988 references it was written against.

### GSM MAP Phase 1 source edition

`github.com/gomaja/go-asn1/telecom/ss7/gsm_map/gsm0902_v3_11_0` holds the
codecs of GSM 09.02 V3.11.0 (April 1995), the final Phase 1 edition, which MAP
application contexts of version 1 use. All 149 of its types are typed: the 94
declared in its modules, the 47 written inline in its OPERATION and ERROR
macros, and 8 nested types lifted from those. The native catalogue keeps the
53 coded operations and 39 errors under Q.773 (11/1988) Annex A. Each
operation keeps its parameter and result types and its ERRORS and LINKED
lists, with an absent RESULT kept apart from an empty one, and each error its
parameter type. `DeregisterMobileSubscriber` is declared without a code, so it
is not in the catalogue. `LookupMacroOperation` and `LookupMacroError` build
only the requested entry. The package holds codecs only. Dialogue and
procedure state stay with the wrapper.

A wrapper chooses this package from the dialogue's application context:
version 1 selects it, and the operation code then selects the parameter,
result or error parameter. An operation code alone does not identify the
edition.

The modules use three X.208 (11/1988) notations that later ASN.1 dropped,
and the package keeps their meaning:

- **Components without identifiers** (§§12.5–12.6, 20.1, 22.1, 24.1), as in
  `CUG-Information` and `Password`. Such a component is named after its
  zero-based position in the printed list: `CUGInformation.Component1`,
  `Password.Alternative0` and `Password.Alternative1`. An inline macro type
  takes the name of its definition and role, such as `ActivateSSArgument`.
- **A union of an alphabet and a size** (§§36.6–36.8). `Password`'s
  NumericString alternative is printed as
  `FROM ("0"|"1"|"2"|"3"|"4"|"5"|"6"|"7"|"8"|"9") | SIZE(4)`, and a value is
  valid when it satisfies either operand. Later editions write an
  intersection instead.
- **SIZE on GeneralizedTime** (§32.3, Table 7, §37.4):
  `CallDateTime ::= GeneralizedTime (SIZE (14 .. 24))` counts characters.

GeneralizedTime follows X.208 §32.3 and the standards it brings in:
ISO 3307:1975 §2.5 limits seconds to 00–59, and ISO 4031:1978 §3 writes a
time differential as a sign and four digits. The package refuses second 60
and hour-only differentials and enforces `CallDateTime`'s SIZE, both when
decoding and when encoding; fresh encoding refuses such a time even with
`ber.WithTolerance`. The TS 29.002 package and the Phase 2 edition keep their
own rules.

Strict decoding applies the edition's BER profile, GSM 09.02 V3.11.0 §6.1:
primitive OCTET STRING, and, where the definite form is used, short lengths
below 128 and long-form lengths in the fewest octets. That text imposes no
primitive BIT STRING and no definite-only constructors, so the profile does
not either. `ber.WithTolerance` records a representable violation instead of
refusing it, and strict replay of such a value refuses it. Fresh encoding
checks the source constraints.
The package's generated diagnostics cite X.208 and X.209 (11/1988). The
MAP runtime's structural diagnostics keep their 2021 citations; the
package documentation gives the 1988 clause of each, or the reason there is
none.

The locked modules keep their original bytes. Eighteen approved readings
apply when parsing, each an exact source replacement with its location and
reason: operation 19 and errors 33 and 37 get the governor or the `=` their
declarations need, operation 48 the declared `NoteMSPresent`, four ERRORS and
LINKED lists their opening braces, eight references their single declared
targets, and two import lists their missing commas.

No capture of this edition exists. Its 160 synthetic values, two for each of
the 80 typed operation and error roles, decode strictly into typed values,
replay byte for byte, and encode from their typed fields alone to the same
bytes. Erlang/OTP 29 with ASN.1 5.5.2 decodes all 160 of them independently
and pycrate 0.7.11 decodes 154, with the same typed fields. OCTET STRING
fields carry their source bytes, and protocols carried inside them need their
own codecs.

This is a historical edition by design. ITU-T withdrew X.208 and X.209 on
30 October 2002 in favour of X.680–X.683 and X.690, Q.773 (11/1988) has been
superseded, and the edition keeps the 1988 references it was written against.

### Owned runtimes

Every generated protocol family in `go-asn1` carries its own owned runtime — there is no shared root `runtime` package. Each runtime's types have distinct Go type identities. Take options, errors, BIT STRINGs, object identifiers, times and raw values from that protocol family's own runtime:

| Package | Runtime | Encoding rules |
| --- | --- | --- |
| `telecom/esim/sgp22`, `telecom/esim/sgp32` | `telecom/esim/runtime` | `telecom/esim/runtime/ber` |
| `telecom/ss7/tcap` | `telecom/ss7/tcap/runtime` | `telecom/ss7/tcap/runtime/ber` |
| `telecom/ss7/gsm_map` | `telecom/ss7/gsm_map/runtime` | `telecom/ss7/gsm_map/runtime/ber` |
| `telecom/lte/s1ap` | `telecom/lte/s1ap/runtime` | `telecom/lte/s1ap/runtime/aper` |
| `telecom/lte/x2ap` | `telecom/lte/x2ap/runtime` | `telecom/lte/x2ap/runtime/aper` |
| `telecom/lte/lppa` | `telecom/lte/lppa/runtime` | `telecom/lte/lppa/runtime/aper` |
| `telecom/lte/rrc` | `telecom/lte/rrc/runtime` | `telecom/lte/rrc/runtime/uper` |
| `telecom/lte/lpp` | `telecom/lte/lpp/runtime` | `telecom/lte/lpp/runtime/uper` |
| `telecom/umts/rrc` | `telecom/umts/rrc/runtime` | `telecom/umts/rrc/runtime/uper` |

The former shared root `runtime/` package and root evidence manifest are removed now that SGP.22 and SGP.32 use their dedicated eSIM runtime (`telecom/esim/runtime`, `telecom/esim/runtime/ber`, `telecom/esim/runtime/tag`) and record release provenance in [telecom/esim/RELEASE-EVIDENCE.json](telecom/esim/RELEASE-EVIDENCE.json). Callers migrating from the former shared runtime should also account for the normalized BER and tag APIs matching TCAP and GSM MAP:

- BER diagnostic and tolerance names: `WithTolerance`, `*ValidationError`, `Violation`, and `RuleRef` replace `WithConstraintTolerance`, `*ConstraintError`, and `ConstraintViolation`.
- Checked tag encoding: `tag.Tag.Encode()` now returns `([]byte, error)` instead of panicking or dropping invalid tag numbers.
- Explicit indefinite length encoding: `ber.EncodeLength(n)` returns `nil` for negative `n` instead of `[]byte{0x80}`. Use `ber.EncodeIndefiniteLength()` for BER indefinite lengths (X.690 §8.1.3.6) and `ber.EncodeLengthChecked(n)` to receive an error on negative definite lengths.

The encoding-rules packages keep the names of the former shared `runtime/per`
for the parts they provide, and the PER sections below qualify them as `aper.`
or `uper.`. For example, the former `per.ErrExtraData` is `ErrExtraData` from
`telecom/lte/s1ap/runtime/aper` for S1AP, and the former `per.ErrTruncated` is
`ErrTruncated` from `telecom/lte/rrc/runtime/uper` for LTE RRC.

#### LPP and UMTS RRC callers

LPP and UMTS RRC moved to their own runtimes after the other four. A caller
of either package takes the names it uses from the package's own runtime. The
owned runtimes carry only what their package needs, so shared helpers that
neither uses, such as the APER functions, have no counterpart there:

- `runtime.BitString`, `runtime.UTCTime`, `runtime.ParseUTCTime`,
  `runtime.ErrNoCanonicalTime` and the other value types and errors come from
  the package's own `runtime`.
- `uper.DecodeOptions`, `uper.DecodeLimits`, `uper.ToleranceLog`,
  `uper.FinalPadding`, `uper.ErrTruncated` and the other UPER names come from
  the package's own `runtime/uper`; for UMTS RRC this includes
  `uper.ContainedDecoding`, `uper.DeferOnError`, `uper.DeferralLog` and
  `uper.Deferred`. LPP has no `CONTAINING` and so no contained-decoding
  options.
- Compare tolerance kinds by name. LPP's runtime carries only the kinds LPP
  can produce, so their numeric values differ from the former shared runtime's: for
  example, its `ToleratedTruncatedExtension` is 2, where the former shared
  `runtime/per` used 3.

UMTS RRC's `TrailingBitsTolerance` now covers the outer PDU only, the
extension and padding parts of TS 25.331 V19.0.1 §12.1.3. Bits after a value
inside a `BIT STRING (CONTAINING ...)`, which X.691 (02/2021) §11.1.3.2
forbids, or a suffix longer than the padding after a value inside an
`OCTET STRING (CONTAINING ...)`, need the separate
`ContainedBitsTolerance *uper.ContainedBitsPolicy` (#210). A caller that
relied on the former combined behaviour sets both:

```go
import (
    umts "github.com/gomaja/go-asn1/telecom/umts/rrc"
    "github.com/gomaja/go-asn1/telecom/umts/rrc/runtime/uper"
)

var runs uper.ToleranceLog
var value umts.InterRATHandoverInfo
err := value.UnmarshalUPERWithOptions(wire, uper.DecodeOptions{
    TrailingBitsTolerance:  &runs,
    ContainedBitsTolerance: &uper.ContainedBitsPolicy{Log: &runs},
})
```

`Log` is required. `MaxBits` bounds the tail, with zero meaning any length,
and `ZeroOnly` refuses a tail with a one bit, so
`uper.ContainedBitsPolicy{Log: &runs, MaxBits: 7, ZeroOnly: true}` accepts at
most seven zero bits. Without the policy a contained tail is refused, and
under `DeferOnError` the contained value is kept raw with that error while the
rest decodes. LTE RRC keeps the combined rule of TS 36.331 V19.4.0 §8.1.

A protocol carried inside another stays an opaque octet string in the outer
package. For example, S1AP carries an LPPa PDU as its `LPPaPDU` IE value, a
`[]byte`, so the two packages exchange only bytes.

### LPPa typed API

The LPPa package (3GPP TS 36.455 V19.0.0) has a typed API that replaces the
earlier decode-then-dispatch interface.

- **Decoding.** `LPPAPDU` and every other SEQUENCE and CHOICE type have
  `UnmarshalAPER(data []byte, options ...aper.DecodeOption) (aper.DecodeReport, error)`.
  A named list `Xxx` has
  `UnmarshalAPERXxx(data, options...) (XxxComplete, aper.DecodeReport, error)`.
  A named type with no methods, such as `LPPATransactionID` (an `int64`), is
  decoded through its codec: `LPPATransactionIDCodec().DecodeAPER(data, options...)`.
  One call decodes every known procedure body, IE value and extension value
  into typed fields, for example
  `pdu.InitiatingMessage.Value.AsECIDMeasurementInitiationRequest()`.
  Each of these values also has `Selected()`, which returns the value of the
  active alternative, as its `As…` method does, without trying each accessor.
  It reports false for an opaque or empty value. Where two alternatives share
  a Go type, the field's `Id` or the message's procedure code tells them apart.
  The following are removed, together with their `Decoded…` result types:
  `DecodeValueRecursive`, `DecodeInitiatingMessageValue`,
  `DecodeSuccessfulOutcomeValue`, `DecodeUnsuccessfulOutcomeValue`,
  `DecodeIEFieldValue`, `DecodeExtensionFieldValue` and the
  `Decode…Recursive` helpers.
- **Strict decoding.** By default, decoding refuses encodings that ITU-T X.691
  (02/2021) forbids, including non-zero terminal padding in a complete value
  (§11.1.4), which the earlier package accepted.
  - `aper.WithReceiverMode()` names the receiver policy of TS 36.455 §10. Its
    wire tolerance set is empty, so it accepts exactly what default decoding
    accepts, and both report the same observations, such as an unknown IE.
  - `aper.WithNonzeroTerminalPadding()` accepts what §11.1.4 refuses: a
    complete value or open type (§11.2.1) whose terminal padding bits are not
    zero, and a one-octet empty encoding whose octet is not zero. The typed
    value is kept, and each occurrence is reported as an observation of kind
    `aper.NonzeroTerminalPadding` or `aper.NonzeroEmptyEncoding`, with the
    value's path, the padding's input bit spans where they are known
    (`Location.HasWireLocation`), and its `PaddingBits` and `PaddingCount`. A
    value decoded with such padding encodes to its received octets while it
    is unchanged; after any edit the whole value encodes afresh with zero
    padding, as `WithoutReplay()` and a new value do. Without the option both
    modes refuse such input and name the value.
  - `aper.WithLimits(aper.Limits{…})` bounds the input, nesting, element
    counts, work and allocation of each call; `aper.DefaultLimits()` returns
    the defaults.
- **Encoding and replay.**
  `MarshalAPER(options ...aper.EncodeOption) ([]byte, error)` encodes a value.
  - A decoded value that is not changed encodes to the octets it was decoded
    from.
  - An edited value re-encodes only the changed parts and their framing.
  - A value that is edited and then restored encodes to its received octets
    again.
  - A value's `WithoutReplay()` method, or the `aper.WithoutReplay()` option,
    produces the fresh preferred encoding through every nested value.

  Decoding runs no encoder.
- **Construction and checks.**
  - `ValidateMessage` checks a decoded or constructed PDU against the
    elementary procedure and PDU definitions of TS 36.455 §§9.3.3–9.3.4. It
    reports issues of eight kinds, from
    `MissingMandatory` and `WrongCriticality` to `ValueIDMismatch`.
  - Checked builders such as `NewErrorIndication(fields, options...)` run the
    same checks and refuse a message that has a blocking issue.
  - Procedure descriptors build each elementary procedure's messages, for
    example `ErrorIndicationProcedure().Initiating().Build(body, transactionID)`.
    `NewLPPAPDUInitiatingMessage` wraps the result in a PDU.
- **Removed low-level entry points.** The following are removed:
  - the bit-buffer variants `MarshalAPERTo`, `UnmarshalAPERFrom`,
    `MarshalAPERXxxTo` and `UnmarshalAPERXxxFrom`;
  - `UnmarshalAPERWithOptions` and its `DecodeOptions` from the removed
    `runtime/per` package;
  - the container-level functions `MarshalAPERProtocolIEContainer` and
    `UnmarshalAPERProtocolIEContainer`, with their `List`, `Pair`,
    `ProtocolExtensionContainer` and `PrivateIEContainer` counterparts;
  - the `…Complete` container wrappers, such as `ProtocolIEContainerComplete`.

  Each message's IE container has a concrete type: `ErrorIndicationIEContainer`
  holds `ErrorIndicationIEField` values. The generic forms, such as
  `ProtocolIEContainer[V]` and `ProtocolIEField[V]`, are no longer exported,
  because callers could not instantiate them with the package's value types.
  The 50 IE container and IE field forms over extension object sets are
  no longer exported either. TS 36.455 §9.3.8 defines `ProtocolIE-Container`
  and `ProtocolIE-Field` over `LPPA-PROTOCOL-IES` sets only, so the ASN.1 never
  uses these forms. The extension containers and fields of those sets, such
  as `…ExtContainer` and `…ExtField`, are unchanged.
- **Payloads.** An LPPa PDU carried by another protocol is decoded and
  encoded through a payload codec that the caller supplies:
  - `(lppa.NewPayloadCodec[lppa.LPPAPDU]{}).Call(decode, encode)` creates it;
  - `(lppa.DecodePayload[lppa.LPPAPDU]{}).Call(data, codec, limits)` decodes;
  - `(lppa.EncodePayload[lppa.LPPAPDU]{}).Call(value, codec, limits)` encodes.
- **Package layout.** The package's types are aliases of definitions in the
  packages under `telecom/lte/lppa/internal/`, where their methods and fields
  are documented. Functions are package-level variables of function type,
  such as `NewErrorIndication`. Call them as before and do not assign to them.
  Each concrete codec or value type is named after the value it serves:
  - `LPPAPDUValueCodec` encodes and decodes `LPPAPDU`;
  - `LPPAPDUAPERValue` holds an `LPPAPDU` with its received encoding;
  - `ErrorIndicationIEContainer` holds the IE fields of `ErrorIndication`.

### X2AP typed API

The X2AP package (3GPP TS 36.423 V19.1.0) has a typed API that replaces the
earlier decode-then-dispatch interface, with the same package layout as LPPa.

- **Decoding.** `X2APPDU` and every other SEQUENCE and CHOICE type have
  `UnmarshalAPER(data []byte, options ...aper.DecodeOption) (aper.DecodeReport, error)`.
  A named list `Xxx` has
  `UnmarshalAPERXxx(data, options...) (XxxComplete, aper.DecodeReport, error)`.
  A named type with no methods, such as `TimeToWait` (an `int64`), is decoded
  through its codec: `TimeToWaitCodec().DecodeAPER(data, options...)`.
  One call decodes every known procedure body, IE value and extension value
  into typed fields, for example
  `pdu.InitiatingMessage.Value.AsHandoverRequest()`.
  Each of these values also has `Selected()`, which returns the value of the
  active alternative, as its `As…` method does, without trying each accessor.
  It reports false for an opaque or empty value. Where two alternatives share
  a Go type, the field's `Id` or the message's procedure code tells them apart.
  The following are removed, together with their `Decoded…` result types:
  `DecodeValueRecursive`, `DecodeInitiatingMessageValue`,
  `DecodeSuccessfulOutcomeValue`, `DecodeUnsuccessfulOutcomeValue`,
  `DecodeIEFieldValue`, `DecodeExtensionFieldValue` and the
  `Decode…Recursive` helpers.
- **Strict decoding.** By default, decoding refuses encodings that ITU-T X.691
  (02/2021) forbids, including non-zero terminal padding in a complete value
  (§11.1.4), which the earlier package accepted.
  - `aper.WithReceiverMode()` names the receiver policy of TS 36.423 §10. Its
    wire tolerance set is empty, so it accepts exactly what default decoding
    accepts, and both report the same observations, such as an unknown IE.
  - `aper.WithNonzeroTerminalPadding()` accepts what §11.1.4 refuses: a
    complete value or open type (§11.2.1) whose terminal padding bits are not
    zero, and a one-octet empty encoding whose octet is not zero. The typed
    value is kept, and each occurrence is reported as an observation of kind
    `aper.NonzeroTerminalPadding` or `aper.NonzeroEmptyEncoding`, with the
    value's path, the padding's input bit spans where they are known
    (`Location.HasWireLocation`), and its `PaddingBits` and `PaddingCount`. A
    value decoded with such padding encodes to its received octets while it
    is unchanged; after any edit the whole value encodes afresh with zero
    padding, as `WithoutReplay()` and a new value do. Without the option both
    modes refuse such input and name the value.
  - `aper.WithLimits(aper.Limits{…})` bounds the input, nesting, element
    counts, work and allocation of each call; `aper.DefaultLimits()` returns
    the defaults.
- **Encoding and replay.**
  `MarshalAPER(options ...aper.EncodeOption) ([]byte, error)` encodes a value.
  - A decoded value that is not changed encodes to the octets it was decoded
    from.
  - An edited value re-encodes only the changed parts and their framing.
  - A value that is edited and then restored encodes to its received octets
    again.
  - A value's `WithoutReplay()` method, or the `aper.WithoutReplay()` option,
    produces the fresh preferred encoding through every nested value.

  Decoding runs no encoder.
- **Construction and checks.**
  - `ValidateMessage` checks a decoded or constructed PDU against the
    elementary procedure and PDU definitions of TS 36.423 §§9.3.3–9.3.4. It
    reports issues of eight kinds, from `MissingMandatory` and
    `WrongCriticality` to `ValueIDMismatch`.
  - Checked builders such as `NewHandoverRequest(fields, options...)` run the
    same checks and refuse a message that has a blocking issue.
  - Procedure descriptors build each elementary procedure's messages, for
    example `HandoverPreparationProcedure().Initiating().Build(body)`.
    `NewX2APPDUInitiatingMessage` wraps the result in a PDU.
- **Removed low-level entry points.** The following are removed:
  - the bit-buffer variants `MarshalAPERTo`, `UnmarshalAPERFrom`,
    `MarshalAPERXxxTo` and `UnmarshalAPERXxxFrom`;
  - `UnmarshalAPERWithOptions` and its options;
  - the container-level functions `MarshalAPERProtocolIEContainer` and
    `UnmarshalAPERProtocolIEContainer`, with their `List`, `Pair`,
    `PairList`, `ProtocolExtensionContainer` and `PrivateIEContainer`
    counterparts;
  - the `…Complete` container wrappers, such as `ProtocolIEContainerComplete`.

  Each message's IE container has a concrete type: `HandoverRequestIEContainer`
  holds `HandoverRequestIEField` values. The generic forms, such as
  `ProtocolIEContainer[V]` and `ProtocolIEField[V]`, are no longer exported,
  because callers could not instantiate them with the package's value types.
  The 602 IE container and IE field forms over extension object sets are
  no longer exported either. TS 36.423 §9.3.8 defines `ProtocolIE-Container`
  and `ProtocolIE-Field` over `X2AP-PROTOCOL-IES` sets only, so the ASN.1 never
  uses these forms. The extension containers and fields of those sets, such
  as `…ExtContainer` and `…ExtField`, are unchanged.
- **Payloads.** An IE that carries another protocol's message stays an octet
  string. To decode or encode one, supply that protocol's functions:
  - `(x2ap.NewPayloadCodec[T]{}).Call(decode, encode)` creates a codec;
  - `(x2ap.DecodePayload[T]{}).Call(data, codec, limits)` decodes;
  - `(x2ap.EncodePayload[T]{}).Call(value, codec, limits)` encodes.

  The calls enforce `PayloadLimits`:
  - decoding checks the input before it runs the supplied function, and the deviation count after;
  - encoding checks the output;
  - a zero field takes its default.
- **Package layout.** The package's types are aliases of definitions in the
  packages under `telecom/lte/x2ap/internal/model/`, where their methods and
  fields are documented. Functions are package-level variables of function
  type, such as `NewHandoverRequest`. Call them as before and do not assign to
  them. Each concrete codec or value type is named after the value it serves:
  - `X2APPDUValueCodec` encodes and decodes `X2APPDU`;
  - `X2APPDUAPERValue` holds an `X2APPDU` with its received encoding;
  - `HandoverRequestIEContainer` holds the IE fields of `HandoverRequest`.

### S1AP typed API

The S1AP package (3GPP TS 36.413 V19.2.0) has a typed API that replaces the
earlier decode-then-dispatch interface, with the same package layout as LPPa
and X2AP.

- **Decoding.** `S1APPDU` and every other SEQUENCE and CHOICE type have
  `UnmarshalAPER(data []byte, options ...aper.DecodeOption) (aper.DecodeReport, error)`.
  A named list `Xxx` has
  `UnmarshalAPERXxx(data, options...) (XxxComplete, aper.DecodeReport, error)`.
  A named type with no methods, such as `MMEUES1APID` (an `int64`), is
  decoded through its codec: `MMEUES1APIDCodec().DecodeAPER(data, options...)`.
  One call decodes every known procedure body, IE value and extension value
  into typed fields, for example
  `pdu.InitiatingMessage.Value.AsHandoverRequired()`.
  Each of these values also has `Selected()`, which returns the value of the
  active alternative, as its `As…` method does, without trying each accessor.
  It reports false for an opaque or empty value. Where two alternatives share
  a Go type, the field's `Id` or the message's procedure code tells them apart.
  The following are removed, together with their `Decoded…` result types:
  `DecodeValueRecursive`, `DecodeInitiatingMessageValue`,
  `DecodeSuccessfulOutcomeValue`, `DecodeUnsuccessfulOutcomeValue`,
  `DecodeIEFieldValue`, `DecodeExtensionFieldValue` and the
  `Decode…Recursive` helpers.
- **Strict decoding.** By default, decoding refuses encodings that ITU-T X.691
  (02/2021) forbids, including non-zero terminal padding in a complete value
  (§11.1.4), which the earlier package accepted.
  - `aper.WithReceiverMode()` names the receiver policy of TS 36.413 §10. Its
    wire tolerance set is empty, so it accepts exactly what default decoding
    accepts, and both report the same observations, such as an unknown IE.
  - `aper.WithNonzeroTerminalPadding()` accepts what §11.1.4 refuses: a
    complete value or open type (§11.2.1) whose terminal padding bits are not
    zero, and a one-octet empty encoding whose octet is not zero. The typed
    value is kept, and each occurrence is reported as an observation of kind
    `aper.NonzeroTerminalPadding` or `aper.NonzeroEmptyEncoding`, with the
    value's path, the padding's input bit spans where they are known
    (`Location.HasWireLocation`), and its `PaddingBits` and `PaddingCount`. A
    value decoded with such padding encodes to its received octets while it
    is unchanged; after any edit the whole value encodes afresh with zero
    padding, as `WithoutReplay()` and a new value do. Without the option both
    modes refuse such input and name the value.
  - `aper.WithLimits(aper.Limits{…})` bounds the input, nesting, element
    counts, work and allocation of each call; `aper.DefaultLimits()` returns
    the defaults.
- **Encoding and replay.**
  `MarshalAPER(options ...aper.EncodeOption) ([]byte, error)` encodes a value.
  - A decoded value that is not changed encodes to the octets it was decoded
    from.
  - An edited value re-encodes only the changed parts and their framing.
  - A value that is edited and then restored encodes to its received octets
    again.
  - A value's `WithoutReplay()` method, or the `aper.WithoutReplay()` option,
    produces the fresh preferred encoding through every nested value.

  Decoding runs no encoder.
- **Construction and checks.**
  - `ValidateMessage` checks a decoded or constructed PDU against the
    elementary procedure and PDU definitions of TS 36.413 §§9.3.2–9.3.3. It
    reports issues of eight kinds, from `MissingMandatory` and
    `WrongCriticality` to `ValueIDMismatch`.
  - Checked builders such as `NewHandoverRequired(fields, options...)` run the
    same checks and refuse a message that has a blocking issue.
  - Procedure descriptors build each elementary procedure's messages, for
    example `HandoverPreparationProcedure().Initiating().Build(body)`.
    `NewS1APPDUInitiatingMessage` wraps the result in a PDU.
- **Table codecs.** Each table the package uses has a typed codec variable,
  such as `TAIItemIEValueIEFieldTableCodec(table)`, which returns the concrete
  codec for that table. The generic table-codec factories are not exported.
- **Removed low-level entry points.** The following are removed:
  - the bit-buffer variants `MarshalAPERTo`, `UnmarshalAPERFrom`,
    `MarshalAPERXxxTo` and `UnmarshalAPERXxxFrom`;
  - `UnmarshalAPERWithOptions` and its options;
  - the container-level functions `MarshalAPERProtocolIEContainer` and
    `UnmarshalAPERProtocolIEContainer`, with their `List`, `Pair`,
    `PairList`, `ProtocolExtensionContainer` and `PrivateIEContainer`
    counterparts and the `ERABIEContainerList`, `ERABIEContainerPairList`
    and `ProtocolErrorIEContainerList` pairs;
  - the `…Complete` container wrappers, such as `ProtocolIEContainerComplete`.

  Each message's IE container has a concrete type: `HandoverRequiredIEContainer`
  holds `HandoverRequiredIEField` values. The generic forms, such as
  `ProtocolIEContainer[V]` and `ProtocolIEField[V]`, are no longer exported,
  because callers could not instantiate them with the package's value types.
  The 350 IE container and IE field forms over extension object sets are
  no longer exported either. TS 36.413 §9.3.7 defines `ProtocolIE-Container`
  and `ProtocolIE-Field` over `S1AP-PROTOCOL-IES` sets only, so the ASN.1 never
  uses these forms. The extension containers and fields of those sets, such
  as `…ExtContainer` and `…ExtField`, are unchanged.
- **Payloads.** An IE that carries another protocol's message, such as a NAS
  PDU or an LPPa PDU, stays an octet string. To decode or encode one, supply
  that protocol's functions:
  - `(s1ap.NewPayloadCodec[T]{}).Call(decode, encode)` creates a codec;
  - `(s1ap.DecodePayload[T]{}).Call(data, codec, limits)` decodes;
  - `(s1ap.EncodePayload[T]{}).Call(value, codec, limits)` encodes.

  The calls enforce `PayloadLimits`:
  - decoding checks the input before it runs the supplied function, and the deviation count after;
  - encoding checks the output;
  - a zero field takes its default.
- **Package layout.** The package's types are aliases of definitions in the
  packages under `telecom/lte/s1ap/internal/`, where their methods and fields
  are documented. Functions are package-level variables of function type,
  such as `NewHandoverRequired`. Call them like functions and do not assign to
  them. Each concrete codec or value type is named after the value it serves:
  - `S1APPDUValueCodec` encodes and decodes `S1APPDU`;
  - `S1APPDUAPERValue` holds an `S1APPDU` with its received encoding;
  - `HandoverRequiredIEContainer` holds the IE fields of `HandoverRequired`.

### ObjectIdentifier migration

`runtime.ObjectIdentifier` changed from `[]uint64` to an immutable value.
Replace slice literals with constructors from each protocol's owned `runtime/oid.go`:
`ObjectIdentifierFromArcs`, `ParseObjectIdentifier` (dotted decimals), or
`ObjectIdentifierFromEncoded` (encoded contents). Each returns a value and
an error; `MustObjectIdentifierFromArcs`, `MustObjectIdentifier` and
`MustObjectIdentifierFromEncoded` panic on invalid input.

With the protocol's owned `runtime` imported (for example, `github.com/gomaja/go-asn1/telecom/esim/runtime`), replace the old
construction with the second line:

```go
// Before: oid := runtime.ObjectIdentifier{1, 3, 6, 1, 4, 1}
oid := runtime.MustObjectIdentifierFromArcs(1, 3, 6, 1, 4, 1)
```

Mandatory OID components and `runtime.External.DirectReference` hold a
`runtime.ObjectIdentifier` value; `IsZero()` reports an absent direct
reference. OPTIONAL OID components and OID CHOICE alternatives now hold
`*runtime.ObjectIdentifier`, nil when absent, with JSON `omitempty` instead
of `omitzero`. They include `PrivateIEID.Global` in S1AP, X2AP and LPPa,
`Code.Global` in `tcap` and `gsm_map/ros`,
`MAPRefuseInfo.AlternativeApplicationContext` in `gsm_map`,
`GeneralName.RegisteredID` and `GroupOfDeviceManufacturerOid` in SGP.22 and
SGP.32, and `DefaultSmdpOid` in SGP.32. Construct a CHOICE alternative with
its generated constructor, such as `NewPrivateIEIDGlobal(oid)` or
`NewCodeGlobal(oid)`.
For eSIM (`sgp22`, `sgp32`), use constructors from `github.com/gomaja/go-asn1/telecom/esim/runtime`.
For MAP’s `ros.Code.Global` and `MAPRefuseInfo.AlternativeApplicationContext`,
use constructors from `github.com/gomaja/go-asn1/telecom/ss7/gsm_map/runtime`
to obtain the required MAP-owned object identifier type.
Replace slice indexing or mutation with construction of a new value;
`Arcs()` returns an independent `[]uint64` and a success flag, and `BigArcs()`
returns independently owned arbitrary-precision arcs. `Encoded()` returns
immutable contents, `Bytes()` returns a copy, and `Equal` or `==` compares values.

JSON changed from a number array such as `[1,3,6,1,4,1]` to the
dotted-decimal string `"1.3.6.1.4.1"`; `UnmarshalJSON` accepts only strings.
`MarshalJSON` and `MarshalText` on the zero value return `runtime.ErrInvalidOID`.
Use `IsZero()` to check an absent identifier; `String()` and `StringChecked()`
return empty text for it. For large valid identifiers, decimal conversion
can exceed the limits in each owned `runtime/oid.go`: use `StringChecked()` to receive
the error rather than `String()`, which panics on that limit.

### UPER trace tolerance

By default, UPER decoding accepts after a complete encoding only the one to
seven bits that pad it to an octet boundary (ITU-T X.691 (02/2021)
§§11.1.3.1, 11.2.1). This applies to the top-level value, to a value inside
an `OCTET STRING (CONTAINING ...)` and to each open type. The sender must set
those bits to zero, but the decoder accepts them whatever their value and
keeps nonzero ones, so the input re-encodes unchanged. Zero padding is what an
encoder writes anyway, so it is not kept. The default decode rejects a
longer suffix after the top-level value or a contained value, and any bit
after a value inside a `BIT STRING (CONTAINING ...)`, where §11.1.3.2 allows
no padding.

3GPP-conformant RRC decoding (TS 36.331 §8.1, TS 25.331 §12.1.3) requires
enabling `TrailingBitsTolerance`. TS 36.331 V19.4.0 §8.1 requires RRC decoders
never to report an error for extraneous zero or non-zero bits at the end of a
PDU, or of a `BIT STRING` or `OCTET STRING` constrained with `CONTAINING`; TS
25.331 V19.0.1 §12.1.3 requires UMTS receivers to accept any bit string in the
extension and padding parts of a PDU. The default stays strict X.691, so a
receiver passes a `uper.ToleranceLog` in
`uper.DecodeOptions{TrailingBitsTolerance}`. Tolerance then accepts any suffix
of more than seven bits after the top-level value or after a value inside an
`OCTET STRING (CONTAINING ...)`, and any zero or non-zero bits after a value
inside a `BIT STRING (CONTAINING ...)`. For UMTS RRC, the contained cases
need `ContainedBitsTolerance` as well (see "LPP and UMTS RRC callers" above).
Each accepted run is recorded with its field path, kind, offset and bits, so
no walk of the decoded value is needed. Nonzero bits within the padding the
default decode accepts are kept, and recorded only under
`PaddingObservations` (see "UPER receiver records" below).

```go
package main

import (
    "log"

    umts "github.com/gomaja/go-asn1/telecom/umts/rrc"
    "github.com/gomaja/go-asn1/telecom/umts/rrc/runtime/uper"
)

func replayUPER(wire []byte) ([]byte, error) {
    var tolerated uper.ToleranceLog
    var value umts.InterRATHandoverInfo
    options := uper.DecodeOptions{TrailingBitsTolerance: &tolerated}
    if err := value.UnmarshalUPERWithOptions(wire, options); err != nil {
        return nil, err
    }
    for _, record := range tolerated.Snapshot() {
        log.Printf("%s: %s, %d bits at offset %d", record.Path, record.Kind,
            record.Bits.BitLength, record.Offset)
    }
    tolerated.Reset()
    return value.MarshalUPER()
}
```

Top-level SEQUENCE and CHOICE values, and SEQUENCE OF values through their
`<List>Complete` wrapper, take the same options. A record from inside a list
element is rooted at the list type and carries the element's index, as in
`<List>.Value[1].<Field>`; a list inside a SEQUENCE gives
`<Type>.<ListField>[1].<Field>`.
A log may be shared by concurrent decodes. A successful decode appends all of
its records together; a failed decode appends none. The decoded value keeps the accepted
bits, so `MarshalUPER` reproduces the input octets:

- A suffix after the top-level value, or after a value inside an
  `OCTET STRING (CONTAINING ...)`, is kept in that value's `PERPadding_`, a
  `uper.FinalPadding` (see `Trailing()`). That field is one pointer wide and
  does not allocate for ordinary 0–7 padding bits.
- Bits after a value inside a `BIT STRING (CONTAINING ...)` are kept in the
  host SEQUENCE's `<Field>PERPadding_`, also a `uper.FinalPadding`.

The single zero octet of an empty top-level value, and the single zero bit of
an empty contained value, are part of the complete encoding (X.691 (02/2021)
§§11.1.3.1, 11.1.3.2, 11.1.4). They are never recorded as tolerances; a
nonzero mandated octet or bit, or a missing one, is rejected in both modes,
except that `EmptyEncodingTolerance` accepts a nonzero octet (see "UPER
receiver records" below).

### UPER receiver records

LTE RRC, UMTS RRC and LPP take these opt-in fields in their own
`uper.DecodeOptions`. Each records what it accepts, nothing is recorded unless
the field is set, and a decode that fails records nothing. Default decoding
is unchanged.

- **Padding observations (#206).** `PaddingObservations *uper.ToleranceLog`
  receives a `ToleratedNonzeroPadding` record for each nonzero completion
  padding run that decoding accepts. X.691 (02/2021) §§11.1.3.1 and 11.2.1
  require these bits to be zero. A record has the value's `Path`, the
  `PaddingKind`, the bit `Offset` within the decoded buffer, the received
  `Bits`, and `InputSpans`, the run's positions in the original input, which
  stay empty where the mapping is not known. The kind tells final padding,
  an open type, an extension addition, an addition group (§19.9) and a CHOICE
  extension (§23.8) apart, and the spans skip the length determinants of
  fragmented open types and strings (§11.9.3.8). The option changes neither
  acceptance nor replay.
- **Nonzero empty encodings (#208).** `EmptyEncodingTolerance *uper.ToleranceLog`
  accepts, as `ToleratedNonzeroEmptyEncoding`, a nonzero octet sent for an
  empty complete encoding, which §11.1.3.1 requires to be zero. An unchanged
  value replays the received octet. The single bit of an empty value inside a
  `BIT STRING (CONTAINING ...)` must still be zero (§11.1.3.2).
- **Cut final bitmaps (#207, LTE RRC only).**
  `InlineBitmapRecoveryTolerance *uper.ToleranceLog` accepts an input that
  ends inside the presence bitmap of a final inline `nonCriticalExtension`,
  or exactly where it begins, when every received bitmap bit is zero: the
  parent's presence bit proves the extension present, so none of its bitmap
  bits need to arrive (#224). The extension must be a non-extensible
  SEQUENCE of OPTIONAL components only, and
  nothing may follow it: no later component, list element or length
  fragment, and no open type or contained value around it. Its components are
  absent, and `PERPadding_.InferredInlineBitmap()` reports that they were
  inferred. The `ToleratedIncompleteInlineBitmap` record holds the input's end
  offset, the received bits, if any, and the number inferred. An unchanged
  value replays the received octets; an edited one encodes the complete
  bitmap that §§19.2–19.4 require.

Each field takes its own log, or the same log, to collect the records
together. The APER packages accept and report the same two departures under
`aper.WithNonzeroTerminalPadding()` (see their "Strict decoding" bullets).

### Truncated extension additions

An extension addition of a SEQUENCE or SET, or an extension addition group,
is encoded as an open type whose length determinant gives the length of its
contents (ITU-T X.691 (02/2021) §§19.9, 11.2.2). A PDU cut in transmission
can end inside the last of them, and X.691 makes the whole PDU an error. A
receiver that needs what arrived, such as a trace analyser, passes a
`uper.ToleranceLog` in `uper.DecodeOptions{TruncatedExtensionTolerance}`
(go-asn1#114). The default stays strict.

The tolerance applies only where the end of the input given to the decode
falls inside an addition's open type, its length determinant or its
contents, after the extension bitmap was read in full:

- The root components and every addition before the cut are decoded as
  usual. The cut addition and every later one are absent, and their bits in
  `ExtPresent_` are cleared; no value is built from missing bits. When no
  addition remains, the value is the one received without extensions:
  `ExtCount_` is 0 and `ExtPresent_`, `ExtData_` and `PERExtPadding_` are
  nil.
- A cut in the root, in the extension bitmap, or in an open type or
  contained value that arrived with its full length is still an error under
  this option, with or without more data after it. `ExtensionRecoveryTolerance`
  is a separate opt-in policy for an incomplete value inside a complete known
  SEQUENCE or SET addition. A decoder still rejects a cut in a CHOICE extension
  alternative, which cannot be left absent, and a cut in a value decoded
  later from a deferred `BIT STRING (CONTAINING ...)`. The contents of a
  deferred `OCTET STRING` are decoded later as an input of their own, so
  leave the option off for them: they arrived with their full length.
- One record is logged per cut, as `uper.ToleratedTruncatedExtension`. Its
  path is the path of the strict decode error, ending in the addition's
  `ExtData_[k]`. `Offset` is the first bit of the cut open type and `Bits`
  holds the bits that arrived from there. `Missing` is the length the
  determinant declared minus the bits that arrived, or -1 when the input ends
  inside the determinant; for a fragmented open type it counts the fragment
  that was cut.

An unchanged decoded value re-encodes to the received octets, cut addition
included. Any edit before the cut, in the value or in a value enclosing it,
gives a new, conformant encoding instead: the cut additions are omitted and
their bitmap bits cleared, and the extension bit is cleared when no addition
remains (§§19.1, 19.7, 19.8), so a strict decode accepts it. No field needs
resetting. An addition set anew by the edit is encoded as usual.

```go
import (
    "log"

    rrc "github.com/gomaja/go-asn1/telecom/lte/rrc"
    "github.com/gomaja/go-asn1/telecom/lte/rrc/runtime/uper"
)

var cuts uper.ToleranceLog
var message rrc.ULDCCHMessage
options := uper.DecodeOptions{TruncatedExtensionTolerance: &cuts}
// An RLF-Report-r9 whose v1250 group the end of the PDU cuts short.
if err := message.UnmarshalUPERWithOptions(wire, options); err != nil {
    return err
}
for _, cut := range cuts.Snapshot() {
    log.Printf("%s: %s at bit %d, %d bits missing", cut.Path, cut.Kind,
        cut.Offset, cut.Missing)
}
replay, err := message.MarshalUPER() // equal to wire
```

This option and `ExtensionRecoveryTolerance` (below) are UPER options. The
APER packages take only the options of their typed APIs, listed in their
sections above, so an APER decode refuses a cut extension addition whatever
options it is given.

A decode without the option allocates nothing more. With it, a decode
allocates its trace and field path, as with the other tolerance options. A
decode that meets a cut also keeps, in the cut value's `PERPadding_`, a copy
of the input and the encoding the unchanged value gets, which is no longer.

### Incomplete known extension values

A known SEQUENCE or SET addition may arrive with its declared open-type
length while its inner value is incomplete. Strict decoding rejects it, as
X.691 (02/2021) §§11.2.2 and 19.9 require. An explicit
`uper.DecodeOptions{ExtensionRecoveryTolerance: &log}` accepts only a nested
truncation in that bounded addition. It leaves the failed addition absent,
keeps earlier typed fields, and continues with later additions. A successful
decode logs one `uper.ToleratedIncompleteExtension` record with the ASN.1
path, offset, declared length, consumed bits and strict error. `Offset` is the
first
bit of the addition's open type, its length determinant, in the complete
encoding that contains the extended value: the top-level input, or the
contents of the innermost open type, `OCTET STRING` or `BIT STRING` around it
(go-asn1#235). Set `DecodeOptions.InputSpans` to also fill `InputSpans` with
the addition's open type in the original input, from its length determinant
through its last received content bit. `PaddingObservations` enables the same
mapping and still requires its own log to collect padding records. Separate
spans omit the length determinants of fragmented enclosing encodings (X.691
(02/2021) §§11.2.2, 11.9.3.8). Spans stay empty without either setting, or for
detached buffers with copied, independently supplied or unregistered subsliced
backing bytes. Mapping allocates nested source metadata and projected addition
spans, even on complete decodes; leaving both settings disabled avoids that
cost. `Offset` retains its local meaning. Unchanged values replay exactly;
edits omit the failed addition. Recovery re-reads are bounded and
`Limits.MaxWork` counts all examined bits. This option is independent of
`TruncatedExtensionTolerance` (go-asn1#142).

### Editing decoded PER values

A decoded UPER value can be edited and encoded again. Each complete
encoding decides for itself what it keeps: the top-level value, a value
inside an `OCTET STRING` or `BIT STRING (CONTAINING ...)`, and each open
type. Its kept bits are reproduced only while they still belong to its new
encoding:

- A tolerated suffix, or bits after a value inside a
  `BIT STRING (CONTAINING ...)`, is reproduced only after the value encoding
  it followed, bit for bit. An edit of that value drops it: the value is
  encoded as a new one would be, with zero padding after a complete encoding
  (X.691 (02/2021) §11.1.3.1) and nothing after a value inside a
  `BIT STRING` (§11.1.3.2).
- Nonzero padding is kept while it still fills the final octet exactly;
  otherwise the edited value gets zero padding. Nonzero padding comes only
  from a non-conformant sender, since §11.1.3.1 requires zero bits. Only its
  width is kept, so an edit that leaves the bit length unchanged, or changes
  it by a multiple of eight, keeps it. Padding carries no value, so it does
  not affect decoding.

The APER packages (LPPa, X2AP, S1AP) follow the replay rules of their typed
APIs instead (see "Encoding and replay" in their sections above), and none of
them has a `CONTAINING` component. Nonzero padding reaches them only under
`aper.WithNonzeroTerminalPadding()`: an unchanged value encodes it again, and
after any edit the whole decoded value encodes afresh with zero padding
(§§11.1.4, 11.2.1), as `WithoutReplay()` and a new value do.

```go
var value rrc.RRCConnectionSetupCompleteV8a0IEs
if err := value.UnmarshalUPER([]byte{0x00}); err != nil {
    return err
}
value.NonCriticalExtension = &rrc.RRCConnectionSetupCompleteV1020IEs{}
wire, err := value.MarshalUPER() // 40, as for a newly built value
```

Editing an enclosing value does not touch the bits kept by an unchanged value
inside it: that value still reproduces its received suffix. A tolerantly
decoded message whose nested values kept tolerated bits therefore still needs
tolerance to decode after an edit elsewhere, and differs from a fresh
encoding. To get a fresh, strictly decodable encoding, reset the padding
fields (`PERPadding_`, `<Field>PERPadding_`, `PERExtPadding_`,
`PEROpenTypePadding_`) of the value and of every value inside it. Also reset
`ExtCount_` and `ExtPresent_` for fresh extension bitmaps. To encode only
the current source version, also clear `ExtData_`; this deliberately drops
unknown additions. Keep their data if they must survive, which may require
a wider bitmap. Alternatively, build the value anew.

### Deferred contained values

UPER decoding decodes a value carried in a `BIT STRING (CONTAINING ...)` or
`OCTET STRING (CONTAINING ...)` together with its enclosing value. TS 36.331
V19.4.0 §8.1 and TS 38.331 V19.4.0 §8.1 recommend otherwise for RRC
receivers: "errors in the decoding of the contained type should not cause the
decoding of the entire RRC message PDU to fail", and the contained value is
best decoded "as a separate step". `uper.DecodeOptions.ContainedDecoding`
selects the behaviour:

| Mode | Contained value that decodes | Contained value that fails |
|---|---|---|
| `uper.Eager` (default) | typed | fails the whole decode |
| `uper.DeferOnError` | typed | kept raw with its error; the rest decodes |
| `uper.DeferAll` | kept raw, not decoded | kept raw, not decoded |

The affected values are the 39 contained `OCTET STRING`s of `lte/rrc`, and
the 57 contained `BIT STRING`s and 13 contained `OCTET STRING`s of
`umts/rrc`, one of them `InterRATHandoverInfo`'s `ue-CapabilityContainer`
(TS 25.331 V19.0.1 §11.2). No other package has one.

`DeferOnError` applies at every nesting level: a contained value inside one
that decodes is itself decoded or deferred. `DeferAll` keeps the outermost
contained values raw, and anything nested in them is part of their raw
contents. Only the contained value's own decode, including its final or
trailing bits, is deferred. The enclosing `BIT STRING` or `OCTET STRING` is
decoded and checked first, so a bad length determinant fails the decode in
every mode, as does any other component. TS 25.331 V19.0.1 has no rule for
contained values; the modes still apply to `umts/rrc`. They are independent
of `TrailingBitsTolerance`, which RRC receivers need as well.
Both deferring modes require a `uper.DeferralLog` in
`DecodeOptions.Deferrals`; a decode that defers without one fails. A
successful decode appends one
record per deferred value, in decode order and in the same commit as its
tolerance records; a failed decode appends none:
```go
import (
    "log"

    rrc "github.com/gomaja/go-asn1/telecom/lte/rrc"
    "github.com/gomaja/go-asn1/telecom/lte/rrc/runtime/uper"
)

var tolerated uper.ToleranceLog
var deferred uper.DeferralLog
options := uper.DecodeOptions{
    TrailingBitsTolerance: &tolerated,
    ContainedDecoding:     uper.DeferOnError,
    Deferrals:             &deferred,
}
var message rrc.ULDCCHMessage
if err := message.UnmarshalUPERWithOptions(wire, options); err != nil {
    return err
}
for _, record := range deferred.Snapshot() {
    log.Printf("%s: %v of %d bits kept raw: %v", record.Path, record.Kind,
        record.BitLength, record.Err)
}
```

`Path` is the field path from the top-level type, as for tolerance records.
`Deferred` (#209) is the retained value itself, the one the shell's
`PERPadding_.Deferred()` returns, so a receiver can read its `Bytes()` (a
copy), `BitLength()`, `Kind()` and `Err()` from the log without walking the
path; it is left out of the record's JSON form.
`Err` is nil under `DeferAll`; under `DeferOnError` it carries the same full
path. For a value that is not nested in another contained value, it reads as
the error an Eager decode reports when that value is the first to fail.

A deferred value stays in place with its Go type: an OPTIONAL field stays
non-nil, a CHOICE keeps its alternative, and a mandatory field stays set. The
value is a shell, the zero value of its type, whose `PERPadding_` holds the
raw state. `PERPadding_.Deferred()` returns that state, or nil for any other
value, with `Kind()`, `Bytes()` (a copy), the exact `BitLength()` and
`Err()`. No field is added to any type, and an Eager decode allocates exactly
as before.

A deferred value is decoded later through the normal entry points. The
contents of an `OCTET STRING` are a complete encoding; those of a
`BIT STRING` are read from a buffer bounded to their bit length, and the bits
after the value go to the host's `<Field>PERPadding_`:

```go
import rrc "github.com/gomaja/go-asn1/telecom/lte/rrc"

// lte/rrc: an OCTET STRING (CONTAINING ...) OPTIONAL.
if ies.LateNonCriticalExtension != nil {
    if d := ies.LateNonCriticalExtension.PERPadding_.Deferred(); d != nil {
        var later rrc.RRCConnectionSetupCompleteV8x0IEs
        if err := later.UnmarshalUPERWithOptions(d.Bytes(), options); err != nil {
            return err
        }
        ies.LateNonCriticalExtension = &later
    }
}
```

```go
import (
    umts "github.com/gomaja/go-asn1/telecom/umts/rrc"
    "github.com/gomaja/go-asn1/telecom/umts/rrc/runtime/uper"
)

// umts/rrc: a BIT STRING (CONTAINING ...) OPTIONAL.
if ext.UeCapabilityContainer != nil {
    if d := ext.UeCapabilityContainer.PERPadding_.Deferred(); d != nil {
        bb, err := d.BitBuffer(options)
        if err != nil {
            return err
        }
        var later umts.UECapabilityContainerIEs
        if err := later.UnmarshalUPERFrom(bb); err != nil {
            return err
        }
        padding, err := uper.CaptureDeferredBits(
            bb, "UECapabilityContainerIEs")
        if err != nil {
            return err
        }
        ext.UeCapabilityContainer, ext.UeCapabilityContainerPERPadding_ = &later, padding
    }
}
```

An unchanged deferred value is encoded as its raw bits, so `MarshalUPER`
reproduces the input, padding included, and edits elsewhere leave it alone.

The edit check looks at the shell's state, not at assignments: every typed
field other than `PERPadding_` must still hold its zero value. A shell with a
nonzero typed field fails the encode with `uper.ErrEditedDeferred` instead of
dropping either the edit or the raw bits. A zero value assigned to a field
(`shell.Level = 0`, a nil slice) leaves the shell indistinguishable from an
unedited one, so its raw bits are encoded again. Any intended replacement,
including one made of zero values, therefore takes an explicit step: assign a
new value to the field, or reset the shell with
`shell.PERPadding_ = uper.FinalPadding{}`, which discards the raw bits so that
the shell's typed fields are encoded.

Placement is checked by container kind and encode entry point, not by field
identity. A value deferred from an `OCTET STRING` holds a complete encoding:
its own `MarshalUPER` returns those raw bytes wherever the value is, ordinary
value copies included, so a copy placed in another
`OCTET STRING (CONTAINING ...)` of the same type is encoded from them. A
value deferred from a `BIT STRING` is written as its exact raw bits by a
`BIT STRING (CONTAINING ...)` of the same type. Anywhere else the encode
fails with `uper.ErrMisplacedDeferred`: in a component, list element or
alternative that is not a contained string (all of them encode through
`MarshalUPERTo`), an `OCTET STRING` value in a `BIT STRING`, and a
`BIT STRING` value in an `OCTET STRING` or passed to its own `MarshalUPER`.

JSON stays the semantic typed shape: a deferred value appears as its zero
shell, and its raw state is not in the document. JSON is therefore not a
wire-preserving format; the deferral log and `Deferred()` carry the raw
contents.

Deferral is UPER only: the APER packages take no contained-decoding option,
and none of them has a contained value.

### Present empty values

An OPTIONAL component is absent when its Go value is nil. A present empty
`OCTET STRING`, `BIT STRING` or `SEQUENCE OF` decodes to a non-nil empty value
and is encoded again, in UPER, APER, BER and DER. JSON keeps the difference
too: an OPTIONAL slice-typed field is tagged `omitzero`, so an absent one is
omitted and a present empty one is written as `""` or `[]`. Pointer-typed
fields keep `omitempty`, which already omits only nil.

### Lone extension additions

In UPER and APER, an extension addition written on its own after the
extension marker, outside `[[ ]]`, is encoded as an open type holding the
component's own encoding, with no presence bitmap (ITU-T X.691 (02/2021)
§19.9). A bracketed group, even of one component, keeps its bitmap. Earlier
releases read and wrote a group bitmap inside the open type of a lone
addition, so its value was misread on decode: a present empty value came back
absent and other values were decoded from the wrong bits. Received encodings
still replayed byte-exactly, which hid the loss. These values now decode
correctly in the `lateNonCriticalExtension` of LTE RRC
`SystemInformationBlockType2` to `Type11` and
`SystemInformationBlockType26-r15`, in seven LPP types, in LPPa
`NPRSSubframePartB` and in S1AP `HOReport.candidatePCIList`. BER is not
affected, because each BER extension addition carries its own tag.

### DEFAULT components

In UPER and APER, a SEQUENCE or SET component marked `DEFAULT` is nil when
absent, like an OPTIONAL one. A new value leaves out a component of a simple type that
holds its default value, as ITU-T X.691 (02/2021) §19.5 requires: setting
LTE RRC `MeasObjectEUTRA.OffsetFreq` to `rrc.QOffsetRangeDB0` sends the same
octets as leaving it nil. Simple types are those that are not composite
(§3.7.25): INTEGER, ENUMERATED, BOOLEAN, BIT STRING, OCTET STRING, the
character strings, NULL, OBJECT IDENTIFIER and UTCTime. Equality follows the
abstract value. Trailing zero bits of a BIT STRING with named bits do not
count (X.680 (02/2021) §22.7), and a UTCTime is compared in the form PER
transmits (X.691 §10.6.5, X.690 §11.8). A component of a composite type, such
as a SEQUENCE, SEQUENCE OF or CHOICE, is sent whenever it is set, which §19.5
leaves to the sender. Inside an extension addition group the rule applies to
each component, and the group stays present while it holds a value (§19.9). A
lone extension addition that holds its default is left out.

This applies to 35 components in 31 LTE RRC types, 173 components in 90 UMTS
RRC types and 2 LPP components. S1AP, X2AP and LPPa have no DEFAULT
components.

Decoders accept a DEFAULT component of a simple type that carries its
default value explicitly, as some senders do although §19.5 forbids it. The
rule for such a component is:
- a freshly built value always leaves it out while it holds its default
  (§19.5);
- an unchanged received value re-encodes exactly as received, including a
  non-conforming explicit default, so byte-exact replay holds. The decoded
  value records the explicit default in its `PERPadding_` for this;
- a component edited to another value is sent as it now is, and a component
  received with another value and then set to its default is left out.

Replaying the explicit default is a deliberate exception to §19.5, of the
same kind as the replay of nonzero padding and of a received extension
bitmap width. A composite DEFAULT component has no record: it is sent
whenever it is set. The record adds no field. Recording the first eight such
components of a type allocates nothing, and a record that includes a later
one allocates once; every LTE RRC and LPP type has at most three.

The record shares that `uper.FinalPadding` with the final bits of a complete
encoding, with the raw state of a deferred contained value, with the record
of a cut extension addition and with the kept named-bit BIT STRINGs
described below, and each is kept alongside the others. A deferred value was
not decoded, so it has no record until it is decoded later. Resetting
`PERPadding_` drops those five records and nothing else. For a fresh encoding of a decoded value, also reset
its extension metadata (`ExtCount_`, `ExtPresent_`, `ExtData_`,
`PERExtPadding_`), in the value and in every value inside it. Otherwise a
lone extension addition received explicitly at its default leaves its
received, now empty, extension bitmap behind.

### Named-bit BIT STRINGs

The trailing 0 bits of a `BIT STRING` type with a NamedBitList carry no
value (X.680 (02/2021) §22.7), and PER fixes them (X.691 (02/2021) §§16.2,
16.3). In UPER and APER a new value is sent without trailing 0 bits when the
type has no size constraint, and otherwise with the smallest length that
carries its 1 bits and satisfies the constraint, 0 bits being added up to
the lower bound. In LPP, `otdoa-Mode` of `OTDOA-ProvideCapabilities`
(`SIZE (1..8)`) holding `'1000'B` and `'1'B` is sent alike, with length 1.
Where an extensible constraint's root can carry the value, the root length
is used: a value whose 1 bits fit the root is padded to its lower bound
rather than sent in extension form. A value whose 1 bits do not fit a
constraint without extension fails with `aper.ErrConstraintViolation` or
`uper.ErrConstraintViolation`. A `BIT STRING` without a NamedBitList is sent
with the length its value has.

This applies to 76 components in 53 LPP types. UMTS RRC has 25 such
components, all of a fixed size: a value of another length is now
normalised to that size instead of rejected. LTE RRC, S1AP, X2AP and LPPa
have none.

Decoders accept any length, and the replay rule is that of explicit
defaults:
- a freshly built value is always sent with the minimal length;
- an unchanged received value re-encodes exactly as received, trailing 0
  bits included. The decoded value keeps a copy of each `BIT STRING`
  received with another length, element by element in a list, in the
  `PERPadding_` of the SEQUENCE, SET or CHOICE holding it, or of the
  `<List>Complete` wrapper of a top-level list
  (`PERPadding_.KeptBitString(i)`);
- a `BIT STRING` is sent with its received length only while it holds
  exactly the received value. An edited one, including one edited in place
  or set to another spelling of the same abstract value, is sent with the
  minimal length, while its unchanged siblings and list elements keep
  theirs. A list whose length changed keeps no element's length.

A fixed-size `BIT STRING` needs no record. The record adds no field, and a
value received with minimal lengths allocates exactly as before. Recording a
`BIT STRING` received with another length allocates once for its copy when
the value fits in eight octets, which the record holds inline, and twice when
it is longer, as the unconstrained LPP `lpp-message-segmentation-req-r14` and
`lpp-message-segmentation-r14` values can be. Recording then allocates at
most once more as the holder's record grows, and once for the holder's
record. The former `FinalPadding.WithExplicitDefaults` is now
`uper.FinalPadding.WithRecords`, as it merges both records.

## Available Protocols

Protocols marked with **[compiled]** have generated Go code. Others have placeholder directories ready for future compilation.

### `telecom/` — Telecommunications

#### `telecom/lte/` — 3GPP LTE (4G)

| Package | Spec | Interface | Encoding | Status |
|---------|------|-----------|----------|--------|
| `lte/s1ap` | S1AP | S1 (eNB ↔ MME) | APER | **[compiled]** |
| `lte/x2ap` | X2AP | X2 (eNB ↔ eNB) | APER | **[compiled]** |
| `lte/rrc` | LTE-RRC | Uu (UE ↔ eNB) | UPER | **[compiled]** |
| `lte/m2ap` | M2AP | M2 (MCE ↔ eNB) | APER | planned |
| `lte/m3ap` | M3AP | M3 (MCE ↔ MME) | APER | planned |
| `lte/lpp` | LPP, 3GPP TS 37.355 V19.3.0 | LTE-Uu (UE ↔ E-SMLC) | UPER | **[compiled]** |
| `lte/lppa` | LPPa | SLs (eNB ↔ E-SMLC) | APER | **[compiled]** |
| `lte/lppe` | LPPe | LTE-Uu (UE ↔ location server) | — | planned |
| `lte/lcsap` | LCS-AP | SLg (MME ↔ E-SMLC) | APER | planned |
| `lte/sabp` | SABP | Iu-BC (RNC ↔ CBC) | APER | planned |
| `lte/sbc_ap` | SBc-AP | SBc (MME ↔ CBC) | APER | planned |
| `lte/pcap` | PCAP | Iupc (RNC ↔ SAS) | APER | planned |

In LTE RRC `LocationInfo-r10`, the location coordinates, horizontal velocity,
GNSS time of day, and vertical velocity fields carry LPP values as octets.
Their generated field comments name the matching `lte/lpp` type or constrained
integer decoder (3GPP TS 36.331 V19.4.0 §6.3.5; TS 37.355 V19.3.0 §6.4.1 for the
location and velocity types, §6.5.2.6 for `gnss-TOD-msec`).

LTE RRC is generated from the formal ASN.1 in the official 3GPP TS 36.331
V19.4.0 archive (`36331-j40.zip`).
S1AP and X2AP likewise use the official TS 36.413 V19.2.0 and TS 36.423
V19.1.0 archives (`36413-j20.zip` and `36423-j10.zip`).

The elements of `SystemInfoListGERAN` are `OCTET STRING (SIZE (1..23))`
(TS 36.331 V19.4.0 §6.3.4), so UPER writes each element length as a 5-bit
constrained whole number (X.691 (02/2021) §§17.8, 11.9.4.1). This applies
to the named list, the `si` and `psi` alternatives of `SI-OrPSI-GERAN` and
`CellInfoGERAN-r9.systemInformation-r9`. Earlier releases used an
unconstrained 8-bit length: `[01]` encoded as `001010` instead of `000080`,
and the DL-DCCH message `184080000000` decoded `si` as one empty element
instead of `[00]`.

#### `telecom/nr/` — 3GPP NR (5G)

| Package | Spec | Interface | Encoding | Status |
|---------|------|-----------|----------|--------|
| `nr/ngap` | NGAP | NG (gNB ↔ AMF) | APER | planned |
| `nr/xnap` | XnAP | Xn (gNB ↔ gNB) | APER | planned |
| `nr/e1ap` | E1AP | E1 (CU-CP ↔ CU-UP) | APER | planned |
| `nr/e2ap` | E2AP | E2 (near-RT RIC ↔ RAN) | APER | planned |
| `nr/f1ap` | F1AP | F1 (CU ↔ DU) | APER | planned |
| `nr/rrc` | NR-RRC | NR-Uu (UE ↔ gNB) | UPER | planned |
| `nr/nrppa` | NRPPa | NRPPa (gNB ↔ LMF) | APER | planned |
| `nr/kpm_v2` | KPM v2 | E2 (O-RAN KPM service) | — | planned |
| `nr/rc_v3` | RC v3 | E2 (O-RAN RC service) | — | planned |

#### `telecom/umts/` — 3GPP UMTS (3G)

| Package | Spec | Interface | Encoding | Status |
|---------|------|-----------|----------|--------|
| `umts/ranap` | RANAP | Iu (RNC ↔ CN) | APER | planned |
| `umts/rnsap` | RNSAP | Iur (RNC ↔ RNC) | APER | planned |
| `umts/rrc` | UMTS-RRC | Uu (UE ↔ Node B) | UPER | **[compiled]** |
| `umts/hnbap` | HNBAP | Iuh (HNB ↔ HNB-GW) | APER | planned |
| `umts/rua` | RUA | Iuh (HNB ↔ HNB-GW) | APER | planned |
| `umts/nbap` | NBAP | Iub (Node B ↔ RNC) | APER | planned |
| `umts/sabp` | SABP | Iu-BC (RNC ↔ CBC) | APER | planned |

Compiling `telecom/umts/rrc` needs about 4 GB in one Go compiler process.
On small CI runners, set `GOFLAGS=-p=2` or lower to limit concurrent builds.

The elements of `IntraFreqMeasQuantity-TDD-sib3List`, used by the TDD
branch of `SysInfoType3-v770ext-IEs.deferredMeasurementControlReadingSupport`,
are a two-value ENUMERATED (TS 25.331 V19.0.1 §11.3). Earlier releases
generated an enumeration root count of 0, so the list could neither be
encoded nor decoded; a SIB3 carrying it, such as `848d159cc081063bd511e0`,
was rejected and now decodes `[timeslotISCP, primaryCCPCH-RSCP]`.

#### `telecom/gsm/` — 2G

| Package | Spec | Interface | Status |
|---------|------|-----------|--------|
| `gsm/rrlp` | RRLP | Um (MS ↔ SMLC) | planned |

#### `telecom/ss7/` — SS7 / Intelligent Network

| Package | Spec | Interface | Encoding | Status |
|---------|------|-----------|----------|--------|
| `ss7/tcap` | TCAP | MTP3/SCCP (transaction layer) | BER | **[compiled]** |
| `ss7/ansi_tcap` | ANSI TCAP | MTP3/SCCP (ANSI variant) | BER | planned |
| `ss7/gsm_map` | GSM MAP | C/D/E/Gr (HLR/VLR/MSC) | BER | **[compiled]** |
| `ss7/gsm_map/gsm0902_v4_19_1` | GSM MAP Phase 2 (GSM 09.02 V4.19.1) | Application contexts of version 2 | BER | **[compiled]** |
| `ss7/gsm_map/gsm0902_v3_11_0` | GSM MAP Phase 1 (GSM 09.02 V3.11.0) | Application contexts of version 1 | BER | **[compiled]** |
| `ss7/camel` | CAMEL | gsmSSF ↔ gsmSCF | BER | planned |
| `ss7/inap` | INAP | SSF ↔ SCF (IN CS-1/CS-2) | BER | planned |
| `ss7/ain` | AIN | SSP ↔ SCP (N. America) | BER | planned |
| `ss7/charging_ase` | Charging ASE | CAP/MAP (charging extension) | BER | planned |
| `ss7/ros` | ROS | — (Remote Operations base) | BER | planned |
| `ss7/ansi_map` | ANSI MAP | A/B/D (IS-41 ANSI variant) | BER | planned |
| `ss7/isdn_sup` | ISDN supplementary | DSS1 (Q.931/Q.932) | BER | planned |
| `ss7/q932` | Q.932 | DSS1 (generic procedures) | BER | planned |
| `ss7/q932_ros` | Q.932 ROS | DSS1 (facility IE) | BER | planned |
| `ss7/qsig` | QSIG | QSIG (PBX ↔ PBX) | BER | planned |
| `ss7/lnpdqp` | LNPDQP | NPDB (number portability query) | BER | planned |

##### GSM supplementary services

The `telecom/ss7/gsm_map` supplementary-service types follow 3GPP TS 24.080
V19.4.0 §4.4.2. `SingleRelativeResult.RelativeVelocity` is now a
`*RelVelocityEstimate` sequence with optional signed radial and angular
velocities, uncertainties and unit enumerations. Its BER field uses the
constructed context tag `[3]`; old primitive OCTET STRING velocity encodings
are rejected. A constructed legacy string may be retained as an unknown
extension, with no typed velocity values. Values omitting that field retain
their encoding.

`LCSEventReportArg` and `LCSCancelDeferredLocationArg` gain optional reference
number and GMLC address fields. `LCSSLMTLRArg` gains eight optional fields
for QoS, ranging results, references, addresses and deferred reporting.
`SLMTLRTypePeriodictriggeredrangingSidelink` names enumeration value 1.
`RangingSLPPList` remains constrained to 1..63 elements; 64 is rejected.

#### `telecom/esim/` — eSIM Provisioning

| Package | Spec | Interface | Status |
|---------|------|-----------|--------|
| `esim/sgp22` | SGP.22 | ES9+ (LPA ↔ SM-DP+) | **[compiled]** |
| `esim/sgp32` | SGP.32 | ES2+ (SM-DP+ ↔ SM-DS, IoT) | **[compiled]** |

#### `telecom/li/` — Lawful Interception

| Package | Spec | Interface | Status |
|---------|------|-----------|--------|
| `li/HI2Operations` | HI2 | HI2 (MF ↔ LEMF) | planned |
| `li/lix2` | LI-X2 | X2 (IRI-POI ↔ MF) | planned |

#### `telecom/charging/` — 3GPP Charging

| Package | Spec | Interface | Status |
|---------|------|-----------|--------|
| `charging/gprscdr` | GPRS CDR | Ga (CDF ↔ CGF) | planned |

#### `telecom/atn/` — Aeronautical Telecommunications

| Package | Spec | Interface | Status |
|---------|------|-----------|--------|
| `atn/atn_cm` | ATN Context Management | air-ground (aircraft ↔ ATC) | planned |
| `atn/atn_cpdlc` | ATN CPDLC | air-ground (pilot ↔ controller) | planned |
| `atn/atn_ulcs` | ATN Upper Layer | air-ground (ATN upper layer) | planned |

#### `telecom/tetra/` — TETRA

| Package | Spec | Interface | Status |
|---------|------|-----------|--------|
| `tetra/tetra` | TETRA | Um (MS ↔ SwMI) | planned |

### `security/` — Security & PKI

#### `security/x509/` — X.509 & Certificate Extensions

| Package | Spec | Status |
|---------|------|--------|
| `x509/x509af` | X.509 Authentication Framework | planned |
| `x509/x509ce` | X.509 Certificate Extensions | planned |
| `x509/x509if` | X.509 Information Framework | planned |
| `x509/x509sat` | X.509 Selected Attribute Types | planned |
| `x509/pkix1explicit` | PKIX1 Explicit | planned |
| `x509/pkix1implicit` | PKIX1 Implicit | planned |
| `x509/pkixac` | PKIX Attribute Certificate | planned |
| `x509/pkixalgs` | PKIX Algorithms | planned |
| `x509/pkixproxy` | PKIX Proxy Certificate | planned |
| `x509/pkixqualified` | PKIX Qualified Certificates | planned |
| `x509/pkixtsp` | PKIX Timestamp | planned |
| `x509/pkcs10` | PKCS#10 (CSR) | planned |
| `x509/pkcs12` | PKCS#12 (key store) | planned |
| `x509/ocsp` | OCSP | planned |
| `x509/logotypecertextn` | Logotype Certificate Ext | planned |
| `x509/wlancertextn` | WLAN Certificate Ext | planned |
| `x509/ns_cert_exts` | Netscape Certificate Ext | planned |
| `x509/cbrs_oids` | CBRS OIDs | planned |
| `x509/nist_csor` | NIST CSOR | planned |
| `x509/novell_pkis` | Novell PKIS | planned |
| `x509/tcg_cp_oids` | TCG CP OIDs | planned |

#### `security/cms/` — Cryptographic Message Syntax

| Package | Spec | Status |
|---------|------|--------|
| `cms/cms` | CMS (RFC 5652) | planned |
| `cms/ess` | ESS (RFC 2634) | planned |
| `cms/cmp` | CMP (RFC 9810) | planned |
| `cms/crmf` | CRMF (RFC 4211) | planned |

#### `security/auth/` — Authentication

| Package | Spec | Status |
|---------|------|--------|
| `auth/kerberos` | Kerberos (RFC 4120) | planned |
| `auth/pkinit` | PKINIT | planned |
| `auth/spnego` | SPNEGO | planned |
| `auth/credssp` | CredSSP | planned |

### `directory/` — X.500 / LDAP

| Package | Spec | Interface | Status |
|---------|------|-----------|--------|
| `directory/ldap` | LDAP | TCP/IP (client ↔ directory) | planned |
| `directory/dap` | DAP | DUA ↔ DSA | planned |
| `directory/dsp` | DSP | DSA ↔ DSA (chaining) | planned |
| `directory/disp` | DISP | DSA ↔ DSA (shadow replication) | planned |
| `directory/dop` | DOP | DSA ↔ DSA (operational binding) | planned |
| `directory/x721` | X.721 | manager ↔ agent (managed objects) | planned |

### `voip/` — Voice over IP (H.323 family)

| Package | Spec | Interface | Status |
|---------|------|-----------|--------|
| `voip/h225` | H.225 | RAS: EP ↔ GK; Q.931: EP ↔ EP | planned |
| `voip/h235` | H.235 | — (security framework for H.323) | planned |
| `voip/h245` | H.245 | EP ↔ EP (media control channel) | planned |
| `voip/h248` | H.248/Megaco | MGC ↔ MG (media gateway control) | planned |
| `voip/h282` | H.282 | FECC (far-end camera control) | planned |
| `voip/h283` | H.283 | LCT (logical channel transport) | planned |
| `voip/h323` | H.323 | — (umbrella signaling) | planned |
| `voip/h450` | H.450 | EP ↔ EP (supplementary services) | planned |
| `voip/h450_ros` | H.450 ROS | EP ↔ EP (remote operations) | planned |
| `voip/h460` | H.460 | EP ↔ GK (NAT/firewall traversal) | planned |
| `voip/h501` | H.501 | PE ↔ PE (address resolution) | planned |
| `voip/t124` | T.124 | GCC (conference control) | planned |
| `voip/t125` | T.125 | MCS (multipoint communication) | planned |
| `voip/t38` | T.38 | GW ↔ GW (fax over IP) | planned |

### `network/` — Network Management

| Package | Spec | Interface | Status |
|---------|------|-----------|--------|
| `network/snmp` | SNMP | manager ↔ agent (UDP/161) | planned |
| `network/cmip` | CMIP | manager ↔ agent (OSI stack) | planned |

### `messaging/` — X.400 Messaging

| Package | Spec | Interface | Status |
|---------|------|-----------|--------|
| `messaging/p1` | P1 | MTA ↔ MTA (message transfer) | planned |
| `messaging/p7` | P7 | UA ↔ MS (message store access) | planned |
| `messaging/p22` | P22 | UA ↔ UA (interpersonal messaging) | planned |
| `messaging/p772` | P772 | MMHS (military messaging) | planned |
| `messaging/smrse` | SMRSE | SMSC ↔ SMSC (SMS relay) | planned |

### `osi/` — OSI Protocols

| Package | Spec | Interface | Status |
|---------|------|-----------|--------|
| `osi/acse` | ACSE | — (association control, layer 7) | planned |
| `osi/pres` | Presentation Layer | — (OSI layer 6) | planned |
| `osi/rtse` | RTSE | — (reliable transfer, layer 7) | planned |
| `osi/ftam` | FTAM | — (file transfer, layer 7) | planned |

### `transport/` — Transport & Location

| Package | Spec | Interface | Status |
|---------|------|-----------|--------|
| `transport/ieee1609dot2` | IEEE 1609.2 | DSRC/C-V2X (V2X security) | planned |
| `transport/its` | ITS | ETSI ITS-G5 (vehicle ↔ infra) | planned |
| `transport/ulp` | ULP | SET ↔ SLP (SUPL user plane) | planned |
| `transport/ilp` | ILP | SPC ↔ SLC (SUPL internal) | planned |

### `energy/` — Power Grid (IEC 61850)

| Package | Spec | Interface | Status |
|---------|------|-----------|--------|
| `energy/goose` | GOOSE | IED ↔ IED (multicast events) | planned |
| `energy/sv` | Sampled Values | MU ↔ IED (multicast samples) | planned |
| `energy/mms` | MMS | client ↔ server (IEC 61850 MMS) | planned |

### `metering/` — Smart Metering

| Package | Spec | Interface | Status |
|---------|------|-----------|--------|
| `metering/cosem` | DLMS/COSEM | client ↔ meter (smart metering) | planned |

### `other/` — Miscellaneous

| Package | Spec | Status |
|---------|------|--------|
| `other/z3950` | Z39.50 (library search) | planned |
| `other/c1222` | C12.22 (metering) | planned |
| `other/cdt` | CDT | planned |
| `other/gdt` | GDT | planned |
| `other/glow` | Ember+ Glow | planned |
| `other/akp` | AKP | planned |
| `other/acp133` | ACP 133 (military dir) | planned |
| `other/idmp` | IDMP | planned |
| `other/mpeg_audio` | MPEG Audio | planned |
| `other/mpeg_pes` | MPEG PES | planned |
| `other/mudurl` | MUD URL | planned |
| `other/llc_v1` | LLC v1 | planned |

## Encoding Rules

| Encoding | Description | Used by |
|----------|-------------|---------|
| **APER** | Aligned PER | S1AP, X2AP, NGAP, RANAP, and most 3GPP signaling |
| **UPER** | Unaligned PER | LTE-RRC, NR-RRC, and radio interface protocols |
| **BER/DER** | Basic/Distinguished Encoding Rules | TCAP, MAP, CAMEL, X.509, LDAP, SNMP |
| **OER** | Octet Encoding Rules | Some ITS specs |

## License

Licensed under the [Apache License, Version 2.0](LICENSE). See [NOTICE](NOTICE) for the
attribution of the third-party specifications from which the packages are generated.
