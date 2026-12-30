# Specification requirements for auditing an ActivityPub relay on Cloudflare Workers

Research report — primary sources only (RFCs, W3C specs/reports, FEPs, Mastodon docs + source, NodeInfo, Cloudflare docs).
Compiled 2026-10-27. Every normative claim below is tagged with its source. Anything I could **not** confirm is listed in §11 "Unverified / gaps".

Source reliability tiers used throughout:

| Tier | Meaning |
|---|---|
| **[STD]** | IETF Standards Track RFC / W3C Recommendation |
| **[CG]** | W3C Community Group Final Report (explicitly *non-normative*) |
| **[FEP-FINAL]** / **[FEP-DRAFT]** | Fediverse Enhancement Proposal, status as listed on the FEP index |
| **[IMPL]** | Observed behaviour of a specific implementation (Mastodon source at a named tag, Linzer gem) — *not* a specification |
| **[PROJ]** | A single project's own design document (no standards status) |

---

## 0. Executive summary of the highest-impact findings

1. **The W3C ActivityPub Recommendation contains no description of relays at all.** A case-insensitive search for "relay" across the full text of https://www.w3.org/TR/activitypub/ returns zero matches. Relay behaviour is specified only by **FEP-ae0c (`FINAL`)**, which self-describes as "an informational FEP documenting the current status quo… these are not standardized protocols. They will generally not be conformant with the ActivityPub standard."
2. **There is no FEP that standardises RFC 9421 for the fediverse.** FEP-67ff is *FEDERATION.md* (a documentation convention), **not** HTTP signatures. FEP-8b32 is *Object Integrity Proofs* (embedded JSON-LD proofs), **not** RFC 9421. The authoritative fediverse HTTP-signature profile document is the W3C SocialCG **Community Group Report** "ActivityPub and HTTP Signatures" (CG-FINAL-apsig-20240607) — and it is marked *non-normative*.
3. **`tag="activitypub"` is not in any standard, FEP, or Mastodon code.** Its only documented source is the Activity-Relay project's own `docs/HTTP-MESSAGE-SIGNATURES.md` **[PROJ]**. Mastodon's RFC 9421 verifier never reads `tag`.
4. **Mastodon ≥ 4.7's outbound RFC 9421 signature contains no `nonce`, no `tag`, no `expires`, and no `alg`.** Verified by reading `app/lib/request.rb` (`covered_components` only) plus Linzer 0.8.1 `Signer.populate_parameters` (adds `created` + `keyid` only). ⇒ **A relay that *requires* `nonce` or `tag="activitypub"` on inbound RFC 9421 requests will reject Mastodon.** This is the single most important interop risk in the whole report.
5. **`FEP-f8ac` does not exist.** I enumerated every 4-hex-digit FEP id in the FEP repo's FINAL and DRAFT indices; `f8ac` is absent from both. The relay FEP is **FEP-ae0c**.
6. **RFC 9421 has 2 verified errata** (IDs 8102, 8103): §7.2.8 and §7.5.3 both mis-write `@signature-params` as `@signature-input`. Any implementation or test vector copied from those two places is wrong.
7. **Mastodon publishes NodeInfo `2.0`, not `2.1`**, while FEP-0151 (`FINAL`) says servers SHOULD implement 2.1. Both are legitimate; an auditor should not treat "2.1" as a Mastodon-compat requirement.

---

## 1. RFC 9421 — HTTP Message Signatures **[STD]**

Source: https://www.rfc-editor.org/rfc/rfc9421.html (February 2024, Standards Track, obsoletes nothing; replaced `draft-ietf-httpbis-message-signatures`).
Errata: https://www.rfc-editor.org/errata/rfc9421
Sandbox/test vectors: https://httpsig.org/

### 1.1 Applicability: RFC 9421 is a toolkit, not a profile

§1.4 **[STD]**: an application or profile of RFC 9421 **MUST specify, at a minimum**, all of:

* the set of component identifiers and signature parameters expected/required in the covered-components list;
* the expected Structured Field types of any required/expected covered component fields or parameters;
* a means of retrieving the key material (usually via `keyid`);
* the set of allowable signature algorithms for signers and verifiers;
* a means of determining the algorithm is appropriate for the key material and context;
* a means of determining the key+algorithm are appropriate for the message context;
* a means of determining the context for derivation of message components;
* (if request↔response binding is needed) all elements required for that binding;
* the error messages/codes returned to the signer when verification fails.

**Audit consequence:** for a relay, "we implement RFC 9421" is not a complete statement. The auditor must be able to point at a written profile (required components, allowed algorithms, key-resolution rule, time window, error codes). Mastodon's profile (§4.3 below) and the Activity-Relay profile (§3.5) are the two documented ones in the fediverse.

### 1.2 Header structure: `Signature-Input` and `Signature` (§4)

* §4 **[STD]**: an HTTP message signature **MUST use both** the `Signature-Input` field **and** the `Signature` field, and each **MUST contain the same labels**. A label present in one but not the other **is an error**.
* The label **MUST be unique within a given HTTP message** and is chosen by the signer (unless dictated by `Accept-Signature` negotiation).
* §4.1 **[STD]**: `Signature-Input` is a **Dictionary** Structured Field (RFC 8941 §3.2). Member key = label; member value = covered components serialised as an **Inner List** plus parameters.
* §4.1 **[STD]**: the `Signature-Input` field value **MUST contain the same serialised value used in generating the signature base's `@signature-params` value**. List order and parameter order must be preserved.
* §4.1/§4.2 **[STD]**: `Signature-Input`/`Signature` **MAY** be trailers, but it is **RECOMMENDED** they be header fields only (intermediaries may drop trailers). Multiple fields of the same name MAY appear; labels **MUST** be unique across all field values.
* §4.2 **[STD]**: `Signature` is a **Dictionary** Structured Field; member value is a **Byte Sequence** (`:base64:`).
* §4.3 **[STD]**: multiple distinct signatures MAY be present, each with a unique label. It is **NOT RECOMMENDED** for an intermediary to include the client's `Signature` field value in its own covered components (see §7.3.7 signing-signature-values attack).

Concrete wire example (RFC 9421 §4.1, verbatim):

```http
Signature-Input: sig1=("@method" "@target-uri" "@authority" \
  "content-digest" "cache-control");\
  created=1618884475;keyid="test-key-rsa-pss"
```

```http
Signature: sig1=:P0wLUszWQjoi54udOtydf9IWTfNhy+r53jGFj9XZuP4uKwxyJo\
  1RSHi+oEF1FuX6O29d+lbxwwBao1BAgadijW+7O/PyezlTnqAOVPWx9GlyntiCiHz\
  ...:
```

**Appendix A (Detecting HTTP Message Signatures)** **[STD]** — critical for dual-stack relays:

> "It is recommended that implementors first detect and validate the `Signature-Input` field defined in this specification to detect that the mechanism described in this document is in use and not an alternative. If the `Signature-Input` field is present, all `Signature` fields can be parsed and interpreted in the context of this specification."

This is exactly the rule Mastodon implements (`request.headers['signature-input'].present?`) and what the CG report recommends. **A relay MUST use `Signature-Input` presence — not `Signature` presence — to choose the grammar**, because the two generations both use a field named `Signature` with incompatible grammars.

### 1.3 Covered components: HTTP fields (§2.1)

* §2.1 **[STD]**: component name for an HTTP field is the **lowercased** field name; implementations **MUST** use lowercased field names (`content-type`, `date`, `content-digest`).
* §2.1 **[STD]**: the field value **MUST** be taken from the named header of the target message unless overridden by `req`/`tr`. All non-ASCII field values **MUST** be encoded to ASCII before entering the signature base.
* §2.1 **[STD]**: unless overridden, multiple instances of a field **MUST** be combined into a single value by concatenating with a single comma + single space (`", "`). The canonicalisation algorithm when a correctly-combined value is not directly available: (1) ordered list of each instance's value; (2) strip leading/trailing whitespace from each; (3) replace obs-fold with a single space; (4) join with `", "`.
* §2.1 **[STD]**: it is **RECOMMENDED** that signed messages include only a single instance of any covered field.
* §2 **[STD]**: component values **MUST NOT** contain newline (`\n`) characters.
* §2 **[STD]**: within one covered-components list, each component identifier **MUST occur only once**. Identifiers differing only by parameter are distinct (`"foo";bar` vs `"foo";baz`), but `"foo";bar;baz` and `"foo";baz;bar` are *equivalent* and therefore cannot both appear. Parameter order **MUST be preserved when processing** but is not significant for equality.
* Field parameters: `sf` (strict SF serialisation), `key` (Dictionary member), `bs` (byte-sequence wrapping), `req` (take value from related request), `tr` (take from trailers). §2.1 **[STD]**: `bs` is **not compatible** with `sf`/`key`.
* §2.1.1 **[STD]**: with `sf`, the field value **MUST** be re-serialised using RFC 8941 §4 formal serialisation rules (this replaces optional internal whitespace with a single space). If multiple field values occur they **MUST** be combined into a single List/Dictionary before serialisation.
* §2.1.2 **[STD]**: with `key`, if multiple field values occur they **MUST** be combined into a single Dictionary before serialisation.

Empty field example (RFC 9421 §2.1): header `X-Empty-Header:(SP)` serialises as `"x-empty-header":` followed by a single space and nothing else.

### 1.4 Derived components (§2.2)

§2.2 **[STD]**: the signature context **MUST** be accessible to both signer and verifier, and **MUST** be the same across all components in a given signature. Derived component values **MUST** be limited to printable characters and spaces, **MUST NOT** contain newlines, and **MUST NOT** start or end with whitespace.

| Component | Target | Value rule (RFC 9421) | Example line |
|---|---|---|---|
| `@method` (§2.2.1) | Request | Method as a string, **case-sensitive, no case transformation** | `"@method": POST` |
| `@target-uri` (§2.2.2) | Request | Full target URI per RFC 9110 §7.1, assembled from all URI components **including authority** | `"@target-uri": https://www.example.com/path?param=value` |
| `@authority` (§2.2.3) | Request | Authority per RFC 9110 §7.2, **normalised per RFC 9110 §4.2.3**: hostname lowercased, default port omitted. **SHOULD be used instead of signing `Host`** | `"@authority": www.example.com` |
| `@scheme` (§2.2.4) | Request | Scheme, **MUST be normalised to lowercase** | `"@scheme": http` |
| `@request-target` (§2.2.5) | Request | Full request target. **NOT RECOMMENDED** when HTTP versions other than 1.1 may be in use. Forms: origin (`/path?param=value`), absolute, authority (`www.example.com:80`), asterisk (`*`) | `"@request-target": /path?param=value` |
| `@path` (§2.2.6) | Request | Absolute path, **no query, no trailing `?`**; empty path normalises to `/`; percent-encodings **not** decoded | `"@path": /path` |
| `@query` (§2.2.7) | Request | Entire normalised query string **including the leading `?`**; percent-encodings not decoded; **absent query ⇒ value is `?` alone** | `"@query": ?param=value&foo=bar&baz=bat%2Dman` |
| `@query-param` (§2.2.8) | Request | Single named form-urlencoded parameter. `name` parameter is **REQUIRED**. If a named parameter is covered but absent ⇒ **MUST cause an error**. If a name occurs multiple times in the query, the named parameter **MUST NOT** be included (use `@query` instead) | `"@query-param";name="baz": batman` |
| `@status` (§2.2.9) | Response | Response status code | `"@status": 503` |
| `@signature-params` (§2.3) | Both | Reserved. **MUST** be the last line of the signature base and **MUST NOT** appear in the covered-components list | see §1.5 |

### 1.5 Signature parameters (§2.3) and the signature base (§2.5)

Parameters (all defined in §2.3; IANA "HTTP Signature Metadata Parameters" registry, §6.3.2):

| Param | Type | Normative status in RFC 9421 |
|---|---|---|
| `created` | Integer (UNIX seconds, no sub-second) | Inclusion is **RECOMMENDED** (§2.3); signers **SHOULD** include it (§3.1 step 4) |
| `expires` | Integer (UNIX seconds) | Optional; §3.1: it is "a hint to the verifier"; processing requirements are application-specific |
| `nonce` | String | Optional; "a random unique value generated for this signature". No MUST anywhere in RFC 9421 |
| `alg` | String | Value **MUST** come from the "HTTP Signature Algorithms" registry if used (§3.3) |
| `keyid` | String | Optional in the RFC; usually the key-retrieval hook (§1.4) |
| `tag` | String | Optional; "application-specific tag… used by applications to help identify signatures relevant for specific applications or protocols" |

§2.3 **[STD]**: the signature-parameters component is **REQUIRED as the last line** of the signature base, and its identifier **MUST NOT** be enumerated within the covered components. Parameters have no general order, but **once an ordering is chosen it cannot be changed** without altering the value.

Serialisation is a **parameterised Inner List** per RFC 8941 §4 (§2.3 steps 1–6). Example (§2.3, verbatim):

```
("@target-uri" "@authority" "date" "cache-control")\
  ;keyid="test-key-rsa-pss";alg="rsa-pss-sha512";\
  created=1618884475;expires=1618884775
```

§2.5 signature-base ABNF **[STD]**:

```
signature-base = *( signature-base-line LF ) signature-params-line
signature-base-line = component-identifier ":" SP
    ( derived-component-value / *field-content )
    ; no obs-fold nor obs-text
component-identifier = component-name parameters
component-name = sf-string
derived-component-value = *( VCHAR / SP )
signature-params-line = DQUOTE "@signature-params" DQUOTE
     ":" SP inner-list
```

Note: `component-name` is an `sf-string`, i.e. **the name itself is wrapped in double quotes**, with parameters *outside* the quotes: `"cache-control"`, `"@authority"`, `"example-dictionary";key="foo"`.

§2.5 algorithm **[STD]** — all errors **MUST fail immediately without outputting a signature base**:

1. output = empty string
2. for each covered component in order:
   * 2.1 if the identifier (incl. parameters) was already added ⇒ **error** (duplicate detection)
   * 2.2 append serialised `component-identifier`
   * 2.3 append `:`  · 2.4 append one space
   * 2.5 determine the value; **error** if: unknown parameter; mutually incompatible parameters (`bs`+`sf`); `req` on a request target; unknown/underivable derived component; field absent or value unobtainable
   * 2.6 append canonicalised value · 2.7 append `\n`
3. append `"@signature-params"` + `:` + SP + the Inner List serialisation
4. **produce an error if the output contains any non-ASCII characters**
5. return output

§2.5 **[STD]** also enumerates the MUST-error situations: unknown derived component name; field absent or malformed; unknown/inapplicable parameter; `sf` on a non-SF or unknown-type field; Dictionary-member identifier for an absent/non-Dictionary/malformed field; Dictionary-member or named-query-param identifier referencing an absent/malformed member.

Worked example (RFC 9421 §2.5, Figure 1) — the canonical "what a signed POST body-covering request looks like":

```
"@method": POST
"@authority": example.com
"@path": /foo
"content-digest": sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:
"content-length": 18
"content-type": application/json
"@signature-params": ("@method" "@authority" "@path" "content-digest" "content-length" "content-type");created=1618884473;keyid="test-key-rsa-pss"
```

(The RFC notes no trailing newline after the last line.)

### 1.6 Creating a signature (§3.1)

Signer **MUST** apply:

1. choose algorithm + key material; **MUST** choose key material appropriate for the algorithm and conforming to its requirements (key size/format).
2. set creation time to current time.
3. if applicable set expiration time (a *hint*; length and processing are application-specific).
4. create the ordered covered-component set; then:
   * once chosen, the order **MUST NOT change for the life of the signature**;
   * each identifier **MUST** be either an HTTP field in the context or a derived component from §2.2 / the registry;
   * signers of a request **SHOULD** include some or all of the message control data (`@method`, `@authority`, `@target-uri`, or a combination);
   * signers **SHOULD** include `created`;
   * `@signature-params` **MUST NOT** be present in the covered-components list.
5. create the signature base (§2.5).
6. apply `HTTP_SIGN(M, Ks) -> S`.
7. the byte array output goes in the `Signature` field as a Byte Sequence.

### 1.7 Verifying a signature (§3.2) — the MUST algorithm

Verifier **MUST** apply:

1. Parse `Signature` and `Signature-Input` per §4.1/§4.2 and extract signatures + labels.
   * 1.1 if more than one signature value is present, **determine which to process based on the verifier's policy/configuration**; if no applicable signature is found ⇒ **error**.
   * 1.2 if the chosen `Signature` value has no `Signature-Input` value with the same label ⇒ **error**.
2. Parse the chosen `Signature-Input` value as a **parameterised Inner List** → ordered covered components + signature parameters.
3. Parse the corresponding `Signature` value → byte array.
4. Examine the signature parameters to confirm the signature meets the RFC's requirements **and any additional application requirements** (which components must be covered — §3.2.1).
5. Determine verification key material. "The verifier has to determine the trustworthiness of the key material for the context in which the signature is presented. **If a key is identified that the verifier does not know or trust for this request or that does not match something preconfigured, the verification MUST fail.**"
6. Determine the algorithm:
   * 6.1 start from the set of allowable algorithms known to the application; **if any step selects an algorithm not in this set, validation fails**;
   * 6.2 external means (static config / protocol negotiation) win;
   * 6.3 else derive from keying material;
   * 6.4 else use the explicit `alg` from the registry;
   * 6.5 **if the algorithm is specified in more than one location, the resolved algorithms MUST be the same; if not, the verifier MUST fail verification.**
7. Recreate the signature base (§2.5). The `@signature-params` input is the value of the `Signature-Input` field for this signature serialised per §2.3 — **excluding the label**.
8. If the key material is appropriate for the algorithm, apply `HTTP_VERIFY(M, Kv, S) -> V`.
9. The verification function's result is final.

"If any of the above steps fail or produce an error, the signature validation fails."

### 1.8 §3.2.1 Enforcing application requirements

**[STD]** Applications **MAY** impose requirements beyond the RFC. Non-normative examples given: require a specific set of signed fields (e.g. `Authorization`, `Content-Digest`); enforce maximum signature age from `created`; reject past `expires` ("the expiration time is a hint from the signer and a verifier can always reject a signature ahead of its expiration time"); prohibit certain parameters such as runtime `alg` signalling when the algorithm is determined from the key; ensure `keyid` dereferences to valid/appropriate key material; prohibit or mandate algorithms; require key sizes (2048 vs 1024 bits); **enforce uniqueness of the `nonce` parameter**; require an application-specific `tag` value.

Then two hard MUSTs:

> "Application-specific requirements are expected and encouraged. When an application defines additional requirements, it **MUST** enforce them during the signature verification process, and signature verification **MUST** fail if the signature does not conform to the application's requirements."
>
> "Applications **MUST** enforce the requirements defined in this document. Regardless of use case, applications **MUST NOT** accept signatures that do not conform to these requirements."

### 1.9 Algorithms (§3.3) and the IANA registry (§6.2.2)

`HTTP_SIGN(M, Ks) -> S` and `HTTP_VERIFY(M, Kv, S) -> V`. §3.3 **[STD]**: an HTTP message signature **MUST** use a digital-signature or MAC method appropriate for the key material/environment/needs; the RFC does not limit available algorithms; `alg` values **MUST** come from the registry.

"HTTP Signature Algorithms" registry initial contents (§6.2.2), all status **Active**:

| `alg` | Description | RFC 9421 § | Wire notes |
|---|---|---|---|
| `rsa-pss-sha512` | RSASSA-PSS + SHA-512 | 3.3.1 | MGF1 with SHA-512, **sLen = 64 bytes** |
| `rsa-v1_5-sha256` | RSASSA-PKCS1-v1_5 + SHA-256 | 3.3.2 | `RSASSA-PKCS1-V1_5-SIGN/VERIFY` over SHA-256 of the base. **This is the only algorithm Mastodon ≥4.5 verifies for RFC 9421 (≥4.7 adds ed25519; v5.0 adds ml-dsa-44)** |
| `hmac-sha256` | HMAC + SHA-256 | 3.3.3 | Symmetric; compare output bytewise |
| `ecdsa-p256-sha256` | ECDSA P-256 + SHA-256 | 3.3.4 | `r`,`s` big-endian **zero-padded to 32 octets each, concatenated ⇒ 64-octet raw array. NOT DER/ASN.1** |
| `ecdsa-p384-sha384` | ECDSA P-384 + SHA-384 | 3.3.5 | `r`,`s` **48 octets each ⇒ 96-octet raw array. NOT DER** |
| `ed25519` | EdDSA curve edwards25519 | 3.3.6 | Ed25519 per RFC 8032 §5.1.6/5.1.7, **no prehash**; signature is the 64-octet `R‖S` |

§3.3.7 JWS algorithms: the signature base is used as the **entire JWS Signing Input**; the JOSE header is not used and the base is **not** Base64url-encoded first; output is the byte array *prior to* Base64url encoding. JWS `alg` **MUST NOT** be `none` and **MUST NOT** be any algorithm with JOSE Implementation Requirement "Prohibited". JWA values are **not** in the registry, so `alg` is not used at all with JOSE.

**Post-quantum extension (not in RFC 9421):** C2SP "Post-Quantum Algorithms for HTTP Message Signatures" v1.0.1 — https://c2sp.org/httpsig-pq — defines `alg` values `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87` (FIPS 204). Key facts relevant to an auditor: signature sizes 2420/3309/4627 octets ⇒ Base64 field values of **3228 / 4412 / 6172 octets** before label/delimiters; the doc warns that "per-field and total header limits of around 8 kilobytes are common; a single ML-DSA-87 signature consumes most of such a limit". ML-DSA context `ctx` is fixed to the empty string; HashML-DSA and prehashing **MUST NOT** be used. Mastodon v5.0.0 verifies `ml-dsa-44` **[IMPL]**.

### 1.10 Other IANA registries created by RFC 9421

* **§6.3.2 HTTP Signature Metadata Parameters** (Expert Review): `alg`, `created`, `expires`, `keyid`, `nonce`, `tag`. Registration template requires the name to conform to the RFC 8941 `key` ABNF and **SHOULD NOT exceed 20 characters**.
* **§6.4.2 HTTP Signature Derived Component Names** (Expert Review): `@signature-params`, `@method`, `@authority`, `@scheme`, `@target-uri`, `@request-target`, `@path`, `@query`, `@query-param`, `@status`. Name **MUST** begin with `@` followed by lowercase `a-z`, `0-9`, `-`, **SHOULD NOT exceed 20 characters**.
* **§6.5.2 HTTP Signature Component Parameters** (Expert Review): `sf`, `key`, `bs`, `tr`, `req`, `name`.
* **§6.1** registers the field names `Signature-Input`, `Signature`, `Accept-Signature`.

### 1.11 RFC 8941 Structured Fields rules that bite implementations **[STD]**

Source: https://www.rfc-editor.org/rfc/rfc8941.html

* §1.1: **intentionally strict processing**; "the only error handling defined is to fail the operation altogether".
* §1.2: "When parsing from HTTP fields, implementations **MUST** have behavior that is indistinguishable from following the algorithms. If there is disagreement between the parsing algorithms and ABNF, the specified algorithms take precedence."
* §4.2 step 7: after parsing, discard leading SP; **if input is not empty, fail parsing**.
* §4.2: "If parsing fails — including when calling another algorithm — **the entire field value MUST be ignored** (i.e., treated as if the field were not present in the section). This is intentionally strict… and specifications referencing this document are **not allowed to loosen this requirement**."
  * ⚠️ For `Signature-Input`, "ignore the field" and "reject the request" are *different* outcomes. RFC 9421 §3.2 step 1.2 makes a missing `Signature-Input` for a chosen label an **error**, so a signature-bearing request whose `Signature-Input` fails SF parsing must fail verification, not silently fall through. Mastodon surfaces this as `Mastodon::MalformedHeaderError` → HTTP **400** (vs 401 for verification failure) **[IMPL]**.
* §4.2: parsers **MUST** combine all field lines matching the name into one comma-separated value before parsing.
* §3.3.5 Byte Sequence ABNF: `sf-binary = ":" *(base64) ":"`, base64 alphabet `ALPHA / DIGIT / "+" / "/" / "="`. §4.1.8: encoded data **is required to be padded with `=`**; pad bits **SHOULD** be zero.
* §3.3.1 Integer: range −999,999,999,999,999 … 999,999,999,999,999 (≤15 digits), `sf-integer = ["-"] 1*15DIGIT`. ⇒ `created`/`expires` are Integers, not Strings.
* §3.3.3 String: printable ASCII `%x20–%x7E` only; only `"` and `\` may be escaped; **other characters after `\` MUST cause parsing to fail**. No Unicode in Strings — non-ASCII must go in a Byte Sequence.
* §3.1.2 Parameters: `param-key = ( lcalpha / "*" ) *( lcalpha / DIGIT / "_" / "-" / "." / "*" )` — **keys cannot contain uppercase**. Boolean-true parameters **MUST omit the value when serialised** (`;bs`, not `;bs=?1`), though parsers must still accept `?1`.
* §3.1.1 Inner List ABNF: `inner-list = "(" *SP [ sf-item *( 1*SP sf-item ) *SP ] ")" parameters` — items separated by **one or more spaces**.
* Minimum parser capacities (**MUST support**): Lists ≥1024 members; Inner Lists ≥256 members; ≥256 parameters per Item/Inner List; parameter keys ≥64 chars; Dictionaries ≥1024 pairs with keys ≥64 chars; Strings ≥1024 chars; Tokens ≥512 chars; Byte Sequences ≥16384 octets after decoding.
* §3.2: "Recipients **MUST** ignore members whose keys are undefined or unknown, unless the field's specification specifically disallows them."

### 1.12 Nonce semantics and replay protection

RFC 9421 is deliberately thin here:

* §2.3 defines `nonce` as "a random unique value generated for this signature as a String value." Nothing else. There is **no MUST** to send one, no uniqueness requirement on verifiers, and no registry of nonce lifetimes.
* §3.2.1 lists "Enforcing uniqueness of the `nonce` parameter" as a *permitted application-specific* requirement.
* §7.2.2 (Signature Replay) **[STD]** is the operative guidance:
  > "Since HTTP message signatures allow sub-portions of the HTTP message to be signed, it is possible for two different HTTP messages to validate against the same signature. The most extreme form of this would be a signature over no message components… To counteract these kinds of attacks, it's first important for the signer to **cover sufficient portions of the message to differentiate it from other messages**. In addition, the signature **can** use the `nonce` signature parameter to provide a per-message unique value to allow the verifier to detect replay of the signature itself if a nonce value is repeated. Furthermore, the signer **can** provide a timestamp for when the signature was created and a time at which the signer considers the signature to be expired, limiting the utility of a captured signature value."
* §7.2.2 also: a verifier wanting to force a fresh signature can send `Accept-Signature` with a new `nonce`; a pure replayer cannot satisfy it.
* §7.1.2 (Use of TLS) **[STD]**: signatures do not negate the need for TLS; "TLS also protects the signature data itself from being captured by an attacker. This is an important step in preventing signature replay." TLS deployment per BCP 195.

**Audit consequence:** requiring `nonce` is a *hardening choice*, not conformance — and it is a **compatibility break** with Mastodon (§1.2 of the exec summary, §4.3). If a relay requires `nonce`, the auditor must confirm (a) it is only required of senders known to emit it, or (b) the relay's rejection is intentional and documented. Also: RFC 9421 gives no guidance on nonce-store lifetime; the only guidance is that the store must cover the acceptance window implied by `created`/`expires`.

### 1.13 Security considerations a verifier MUST/should act on (§7)

§7 preamble **[STD]** — a message is only "covered" if **all** of:

1. a signature is expected or allowed on the message by the verifier;
2. the signature exists on the message;
3. the signature is verified against the identified key material and algorithm;
4. the key material and algorithm are appropriate for the context of the message;
5. the signature is within expected time boundaries;
6. the signature covers the expected content, including any critical components;
7. the list of covered components is applicable to the context of the message.

Section-by-section:

| § | Requirement / guidance |
|---|---|
| 7.1.1 | Verifiers **should be tested with both valid and invalid signatures**, ensuring invalid ones fail as expected (guards against "skip verification" bugs that positive-only tests can't catch) |
| 7.1.2 | Signatures do not replace TLS; TLS per BCP 195; TLS is part of replay defence |
| 7.2.1 | Insufficient coverage: "an application of this specification **should require as much of the message as possible to be signed**… The verifier **should only trust message components that have been signed**. Verifiers could also strip out any sensitive unsigned portions of the message before processing continues." |
| 7.2.2 | Replay — see §1.12 |
| 7.2.3 | Do not sign `Via`/`Forwarded` except in tightly coupled scenarios (intermediaries legitimately rewrite them) |
| 7.2.4 | Prefer `created` over the `date` field for time-window calculations; an application "could also put limits on how much skew there is between the `Date` field and the `created` signature parameter". Prefer `@authority` over signing `Host` (Host is HTTP/1.1-specific) |
| 7.2.5 | Labels can be relabelled by intermediaries: "applications **should not** rely on specific labels being present, and applications **should not** put semantic meaning on the labels themselves"; use `tag` instead |
| 7.2.6 | Multiple-signature confusion: "Only signatures from expected signers should be accepted, regardless of the cryptographic validity of the signature itself." Also warns that rejecting a message because *one* of several signatures is invalid lets an attacker DoS valid messages by injecting bad signatures |
| 7.2.7 | `tag` only *limits which signatures to check*; it does not authenticate. "a verifier should only use a value of the `tag` parameter to limit which signatures to check. Each signature still needs to be examined by the verifier to ensure that sufficient coverage is provided" |
| 7.2.8 | Message content: RFC 9421 provides **no** content coverage itself; use RFC 9530 `Content-Digest`. **"Upon verification, it is important that the verifier validate not only the signature but also the value of the `Content-Digest` field itself against the actual received content."** Otherwise an attacker can swap the body and leave the (signed) digest header alone. Also: if an intermediary changes `Content-Encoding`, the digest changes and the signature breaks |
| 7.3.1 | Only vetted keys/algorithms; the registry is a source of trusted algorithms |
| 7.3.2 | Key theft → rotate |
| 7.3.3 | Symmetric crypto means the verifier can forge; prefer asymmetric; if symmetric is allowed, guard against downgrade |
| 7.3.4 | **Key specification mixup**: "The existence of a valid signature on an HTTP message is not sufficient to prove that the message has been signed by the appropriate party. It is up to the verifier to ensure that a given key and algorithm are appropriate for the message in question." |
| 7.3.5 | Non-deterministic primitives (RSA-PSS, ECDSA): **never** verify by re-signing and comparing bytes; always use the defined verify function |
| 7.3.6 | **Key/algorithm downgrade**: same RSA key works for both PSS and v1.5 — an app expecting PSS-only must reject v1.5. Also the classic HMAC-with-public-key attack: "applications are encouraged to use other mechanisms such as static configuration or a higher-protocol-level algorithm specification instead [of `alg`], preventing an attacker from substituting the algorithm specified." |
| 7.3.7 | Signing signature values is exploitable (JACKSON2019); if used for non-repudiation, also cover the corresponding `Signature-Input` |
| 7.4.1 | Don't respond to consistent verification failures by disabling checks or weakening component requirements |
| 7.4.2 | The verifier **needs to make sure signed component values match those in the message itself**; the component that generates the signature base must be trusted by both sides |
| 7.4.3 | Component source/context: don't take context values from untrusted sources; behind a reverse proxy you must know the *external* target URI to derive `@target-uri`/`@authority` correctly |
| 7.4.4 | Multiple contexts: apply the correct context to the correct signature |
| 7.5.1 | **Invalid field names as derived components**: if a component name starts with `@` it must be processed as a derived component and **never** as an HTTP field — otherwise a sender can inject an `@`-prefixed header and substitute derived values |
| 7.5.2 | Semantically equivalent field values: transformations must be applied *before* the value enters the message, never after extraction |
| 7.5.3 | Use fully compliant, trusted SF parsers on both signer and verifier sides (a buggy parser that doesn't enforce quote closing lets an attacker inject content into the base). *Note erratum 8103: the RFC text says `@signature-input` here; it means `@signature-params`.* |
| 7.5.4 | HTTP-version ambiguity ⇒ prefer derived components (`@authority`) over `Host` |
| 7.5.5 | Canonicalisation attacks: obs-fold must be unfolded, repeated fields must be joined — "the entire field value processing algorithm needs to be implemented by all implementations of signers and verifiers" |
| 7.5.6 | Non-list field values (e.g. `Set-Cookie`) can produce ambiguous combined values; either restrict signing to single-instance cases or use `bs` |
| 7.5.7 | Padding attacks with multiple field values: "an application needs to validate the content of the fields covered in the signature in addition to ensuring that the signature itself validates" |
| 7.5.8 | Ambiguous query handling: keep signature-base and application values drawn from a consistent context (URI query only, never merged form params); sign the content when the request has content |
| 8.1 | Same key across verifiers/time is a tracking vector; per-verifier keys or rotation mitigate |
| 8.2 | Signatures provide no confidentiality |
| 8.3 | Oracles: balance useful error feedback against leaking which key/resource exists |
| 8.4 | If you require a field to be signed, the verifier must have access to that field's value |

### 1.14 `Accept-Signature` (§5) — signature challenge/negotiation

* §5 **[STD]**: in a **request**, `Accept-Signature` asks the *server* to sign the **response**; in a **response**, it asks the *client* to sign its **next request** to that server.
* §5 **[STD]**: the target message **MUST** include all labelled signatures indicated, each covering the same identified components.
* §5 **[STD]**: the sender **MUST** include only identifiers appropriate for the target message type (e.g. no `@status` when the target is a request).
* §5 **[STD]**: responses from resources supporting negotiation **SHOULD** either be uncacheable or carry `Vary: Accept-Signature`.
* §5.1: parameter semantics when *requesting* — `created` and `expires` are sent **valueless** ("the signer is requested to generate and include…"); `nonce`, `alg`, `keyid`, `tag` carry the value the signer is requested to use.
* §5.2 step 2.4: "If any requested parameters cannot be fulfilled or if the requested parameters conflict with those deemed appropriate to the target message, the process fails and returns an error." The receiver **MAY** ignore a request that does not fit application parameters.
* §5.2 **[STD]**: "a signature applied to a target message **MUST** have the same label, **MUST** include the same set of covered components, **MUST** process all requested parameters, and **MAY** have additional parameters."

Example (§5.1, verbatim):

```http
Accept-Signature: sig1=("@method" "@target-uri" "@authority" \
  "content-digest" "cache-control");\
  keyid="test-key-rsa-pss";created;tag="app-123"
```

Fediverse status: the CG report notes nobody was known to use `Accept-Signature`; **Fedify ≥ 2.1.0** implements it (on a `401` + `Accept-Signature` response it re-signs and retries), and Mastodon ≥ 4.7 uses a *coarser* variant of the same idea (retry with RFC 9421 on 400/401 without parsing `Accept-Signature`).

### 1.15 Errata (verified) — https://www.rfc-editor.org/errata/rfc9421

| ID | Type | Section | Fix |
|---|---|---|---|
| 8102 | Editorial | §7.2.8 | `"@signature-input": ("@status" "content-digest")` → `"@signature-params": …` |
| 8103 | Technical | §7.5.3 | two occurrences of `@signature-input` → `@signature-params` |

Both verified 2024-10-29 by Francesca Palombini. **Audit action:** any test vector or code comment in the relay that quotes `"@signature-input":` as a signature-base line is reproducing the erratum, not the standard.

### 1.16 RFC 9421 audit checklist

| # | Check | Source |
|---|---|---|
| R1 | Profile selection keyed on **`Signature-Input` presence**, not `Signature` presence | RFC 9421 App. A; Mastodon `SignedRequest#initialize` |
| R2 | Both fields present and **label sets identical**; label mismatch ⇒ reject | §4 |
| R3 | Multiple signatures: explicit selection policy; only expected signers accepted; invalid extra signatures must not DoS valid ones | §3.2 step 1.1, §7.2.6 |
| R4 | `Signature-Input` parsed as parameterised **Inner List** with a strict RFC 8941 parser; parse failure ⇒ fail (not ignore-and-accept) | §3.2 step 2; RFC 8941 §4.2 |
| R5 | Signature base rebuilt from the message; **`@signature-params` line = the exact `Signature-Input` member value minus the label** | §3.2 step 7 |
| R6 | Duplicate covered component identifier ⇒ error | §2 step 2.1, §2 |
| R7 | Unknown component parameter / incompatible params (`bs`+`sf`) / unknown derived component / absent covered field ⇒ error | §2.5 |
| R8 | Non-ASCII in base ⇒ error | §2.5 step 4 |
| R9 | `@`-prefixed names are **never** resolved as HTTP fields | §7.5.1 |
| R10 | Repeated covered fields combined with `", "` and obs-fold unfolded | §2.1, §7.5.5 |
| R11 | `@authority` normalised (lowercase host, default port omitted); `@path` empty ⇒ `/`; `@query` absent ⇒ `?` | §2.2.3/§2.2.6/§2.2.7 |
| R12 | `@target-uri` derived from the **externally visible** URI when behind a proxy/CDN | §1.4, §7.4.3 |
| R13 | Algorithm resolution: allow-list first; conflict between sources ⇒ fail; don't trust attacker-supplied `alg` alone | §3.2 step 6, §7.3.6 |
| R14 | Key appropriateness checked (type/size/context), not just cryptographic validity | §3.2 step 5, §7.3.4 |
| R15 | ECDSA signatures compared as **raw r‖s** (64/96 octets), not DER | §3.3.4/§3.3.5 |
| R16 | RSA-PSS sLen = 64 with SHA-512/MGF1-SHA-512 | §3.3.1 |
| R17 | Never verify by re-signing and comparing (non-deterministic algos) | §7.3.5 |
| R18 | Time window enforced from **`created`**, not `date`; `expires` honoured (and may be tightened) | §7.2.4, §3.2.1 |
| R19 | `Content-Digest` value recomputed against the **actual received bytes** and compared — not merely trusted because it was signed | §7.2.8 |
| R20 | Covered-component values re-validated by the application after the signature passes (padding attacks) | §7.5.7 |
| R21 | Test suite includes **negative** signature cases | §7.1.1 |
| R22 | `tag` used only to *select*, never to *authorise* | §7.2.7 |
| R23 | Labels carry no semantics | §7.2.5 |
| R24 | If `nonce` is required, its store must span the whole acceptance window | §7.2.2 (by implication) |
| R25 | `Accept-Signature` (if emitted) only lists components valid for the target message type; responses uncacheable or `Vary: Accept-Signature` | §5 |

---

## 2. RFC 9530 — Digest Fields (`Content-Digest`) **[STD]**

Source: https://www.rfc-editor.org/rfc/rfc9530.html (Feb 2024). **Obsoletes RFC 3230** and therefore the `Digest` and `Want-Digest` fields.

* §2 **[STD]**: `Content-Digest` is a **Dictionary** (RFC 8941 §3.2) where each **key** is the hash algorithm and each **value** is a **Byte Sequence** conveying the digest output. It applies to *message content* (RFC 9110 §6.4) — i.e. the exact bytes on the wire, after any `Content-Encoding`.
* §3: `Repr-Digest` is the representation-level analogue (not used by the fediverse profile).
* §2 **[STD]**: "A recipient **MAY** ignore any or all digests. Application-specific behavior or local policy **MAY** set additional constraints." — so *requiring* and *validating* the digest is an application rule (RFC 9421 §7.2.8 makes it a security requirement when content coverage matters).
* §2: multiple digests MAY be sent (algorithm agility / transition).
* §2: `Content-Digest` may be a trailer; if so it **MAY** be merged into the header section.
* §5 + §7.2 registry "Hash Algorithms for HTTP Digest Fields":

| Algorithm key | Status |
|---|---|
| `sha-512`, `sha-256` | **Active** |
| `md5`, `sha` (SHA-1), `unixsum`, `unixcksum`, `adler`, `crc32c` | **Deprecated** |

* §5 **[STD]**: Deprecated algorithms "MAY be used to preserve integrity against corruption, but **MUST NOT** be used in a potentially adversarial setting, for example, **when signing Integrity fields' values for authenticity**." ⇒ a relay signing/accepting `Content-Digest: md5=…` or `sha=…` in a signed request is non-conformant.
* §6.3: "Digests explicitly depend on the representation metadata… A signature that protects Integrity fields but not other representation metadata can expose the communication to tampering." ⇒ **if you sign `content-digest` you should also sign `content-type`** (this is exactly what the Activity-Relay profile and Mastodon's outbound RFC 9421 profile differ on — Mastodon signs only `@method @target-uri content-digest`).
* §6.7 Resource exhaustion: implementations may restrict algorithm types, number of validations, or content size — but skipping validation of a more-preferred algorithm leaves a downgrade path.

Exact wire forms:

```http
Content-Digest: sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:
```

```http
Content-Digest: sha-256=:d435Qo+nKZ+gLcUHn7GQtQ72hiBVAgqoLsZnZPiTGPk=:,\
  sha-512=:YMAam51Jz/jOATT6/zvHrLVgOYTGFy1d6GJiOHTohq4yP+pgk4vf2aCsyRZOtw8MjkM7iw7yZ/WkppmM44T3qg==:
```

Preference fields (§4): `Want-Content-Digest` / `Want-Repr-Digest` are Dictionaries of algorithm → Integer weight **0..10** (1 least preferred, 10 most, 0 = not acceptable). They are **only a hint**; ignoring them is not a protocol error.

```http
Want-Content-Digest: sha-512=3, sha-256=10, unixsum=0
```

**Legacy contrast (RFC 3230 `Digest`, still what the fediverse legacy profile uses):** `Digest: SHA-256=<base64>` — plain `key=value`, **not** a Structured Field Byte Sequence (no surrounding colons). Mastodon's verifier lowercases the algorithm key before matching `sha-256` **[IMPL]**, so `SHA-256=` and `sha-256=` both work inbound; Mastodon's own outbound legacy signer emits uppercase `SHA-256=`.

---

## 3. The legacy draft-cavage HTTP Signatures

### 3.1 The draft itself **[STD-draft, expired]**

Source: `draft-cavage-http-signatures-12` (20 Oct 2019), https://datatracker.ietf.org/doc/html/draft-cavage-http-signatures-12 — status "**Replaced** Internet-Draft (individual)… Expired & archived… **not endorsed by the IETF** and has **no formal standing**". Replaced by `draft-ietf-httpbis-message-signatures` → RFC 9421. Mastodon's source header comment still says "Implemented according to HTTP signatures (Draft 6)".

Two mechanisms: a `Signature` **HTTP header** (§4, what the fediverse uses) and a `Signature` **auth-scheme in `Authorization`** (§3, essentially unused in the fediverse).

Parameters (§2.1):

| Param | Status in draft-12 | Notes |
|---|---|---|
| `keyId` | **REQUIRED** | Opaque string. "Implementations **MUST** be able to discover metadata about the key from the `keyId` such that they can determine the type of digital signature algorithm to employ" |
| `signature` | **REQUIRED** | Base64 (RFC 4648 §4) of the signature over the signing string |
| `algorithm` | **RECOMMENDED** | Value from the HTTP Signatures Algorithms Registry and **MUST NOT** be marked "deprecated". "Implementers **SHOULD** derive the digital signature algorithm… from the key metadata identified by the `keyId` rather than from this field. If `algorithm` is provided and differs from the key metadata… an implementation **MUST** produce an error." |
| `created` | **RECOMMENDED** | UNIX integer; "A signature with a `created` timestamp value that is in the future **MUST NOT** be processed"; no sub-second precision |
| `expires` | **OPTIONAL** | UNIX integer; "A signature with an `expires` timestamp value that is in the past **MUST NOT** be processed"; sub-second allowed via decimal notation |
| `headers` | **OPTIONAL** | "SHOULD be a lowercased, quoted list of HTTP header fields, separated by a single space character. **If not specified, implementations MUST operate as if the field were specified with a single value, `(created)`**." Order is significant and **MUST** match concatenation order. "**A zero-length `headers` parameter value MUST NOT be used**" |

§2.2 Ambiguous parameters: duplicated parameters ⇒ the signature **MUST NOT** be processed. Unrecognised or malformed parameters ⇒ **MUST** be ignored.

§2.3 Signature String Construction — the signer **MUST** use the values of each header named in `headers`, **in the order they appear in `headers`**. Guidance: "implementers **SHOULD** at minimum include the `(request-target)` and `(created)` header fields if `algorithm` does not start with `rsa`, `hmac`, or `ecdsa`. Otherwise, `(request-target)` and `date` **SHOULD** be included in the signature."

Rules:

1. `(request-target)` = lowercased `:method` + one ASCII space + `:path` (HTTP/2 §8.1.2.3 pseudo-headers). "**lowercasing only applies to the `:method` pseudo-header and not to the `:path` pseudo-header**." (In practice, and in the draft's own examples, `:path` means path **plus query**.)
2. `(created)`: if `algorithm` starts with `rsa`, `hmac`, or `ecdsa` ⇒ **MUST produce an error**. If the `created` parameter is missing or not an integer ⇒ **MUST produce an error**. Value = the integer from the `created` parameter.
3. `(expires)`: same error conditions as (2).
4. Each line = lowercased field name + `:` + one space + field value. Leading/trailing OWS in the value **MUST** be omitted.
   * 4.1 multiple instances of the same field **MUST** be concatenated with `", "` in transmission order;
   * 4.2 a zero-length value yields just `name:` + space;
   * 4.3 "**Any other modification to the header field value MUST NOT be made**";
   * 4.4 a malformed or unmatched header in `headers` ⇒ **MUST produce an error**.
5. Append `\n` unless it is the last line.

Canonical example (draft-12 §2.3):

```
(request-target): get /foo
(created): 1402170695
host: example.org
date: Tue, 07 Jun 2014 20:51:35 GMT
cache-control: max-age=60, must-revalidate
x-emptyheader:
x-example: Example header with some whitespace.
```

§2.5 Verifying: the server **MUST** (1) recreate the signature string from the message + `headers` + §2.3; (2) verify using `algorithm`, `keyId`, and the base64-decoded `signature` — "**the application verifying the signature MUST derive the digital signature algorithm from the metadata associated with the `keyId` and MUST NOT use the value of `algorithm` from the signed message**." If a header listed in `headers` (or the default `(created)`) is absent ⇒ **MUST produce an error**.

§4.1.1 header example:

```http
Signature: keyId="rsa-key-1",algorithm="hs2019",
  created=1402170695, expires=1402170995,
  headers="(request-target) (created) (expires)
    host date digest content-length",
  signature="Base64(RSA-SHA256(signing string))"
```

Appendix E.2 algorithm registry (as proposed): `hs2019` = **active** (hash SHA-512, signature algorithm *derived from keyId metadata*); `rsa-sha1`, `rsa-sha256`, `hmac-sha256`, `ecdsa-sha256` all = **"deprecated, specifying signature algorithm enables attack vector"**. Appendix C carries the warning "THESE TEST VECTORS ARE OLD AND POSSIBLY WRONG."

Appendix B points at an out-of-draft extension, "HTTP Signature Nonces" (`https://web-payments.org/specs/source/http-signature-nonces/`) — the `nonce` parameter for cavage is **not** defined in draft-12 itself.

### 3.2 What the fediverse actually does (W3C SocialCG CG Report) **[CG]**

Source: "ActivityPub and HTTP Signatures", Final Community Group Report 07 June 2024 — https://www.w3.org/community/reports/socialcg/CG-FINAL-apsig-20240607/ (editor's draft: https://swicg.github.io/activitypub-http-signature/). **The document states "This document is non-normative."**

Signing recipe (§2.1):

1. Load the actor's private key. "**generate and store a 2048-bit or larger RSA keypair**. (Ed25519 is more modern, but not yet widely supported in the fediverse.)"
2. Generate `Digest` (RFC 3230): SHA-256 of the body → Base64 → prefix `SHA-256=`. "(Most servers should generally only require this for POST requests, so you may be able to omit it for GETs.)"
3. Generate `Date`, `Host`, `Content-Type`.
4. `(request-target)` = the request's target URL.
5. Sign those five per cavage-12 §2.3/§2.4; **use `hs2019` as the algorithm**; **all header names lower case**.
6. Put the result in the `Signature` header per cavage-12 §4.

Verification recipe (§2.2), returning **HTTP 401** on failure when a signature is required:

1. `Signature` header absent ⇒ no signature.
2. Extract `keyId`.
3. Resolve the public key (§2.3 below).
4. Extract the algorithm; **if `hs2019`, assume `rsa-sha256`**.
5. Extract signed headers. "**Most fediverse software will reject GET requests without signed `(request-target)`, and POST requests without signed `Digest`, in order to prevent replay attacks.**"
6. Recompute SHA-256(body) → Base64 → `SHA-256=`.
7. If the request has a body, compare with `Digest`; mismatch ⇒ invalid.
8. Compare `Date` to now: "**The standards don't give a concrete time window**… In practice, **an hour plus a few minutes buffer in either direction** may be a good value, to account for both clock skew and differences in time zone/daylight savings configuration."
9. Verify per cavage-12 §2.5.
10. On failure with a cached key, re-fetch actor+key once and retry (key rotation).

Public-key resolution (§2.3):

1. `keyId` should be a URL.
2. Local cache first.
3. Otherwise fetch it, **discarding the fragment first**.
4. If it's an AS2 actor → step 7.
5. If it's a raw `Key` object, follow `controller`/`owner` as the new key id and repeat ("necessary to confirm that the owner actually owns and uses this key").
6. Otherwise fail.
7. Public key = the actor's `publicKey` property — may be a compacted id, an expanded object, or a list; if a list, pick the entry whose `id` matches `keyId`. Missing `publicKey` or missing `publicKeyPem` ⇒ *key not found*.
8. **Check the key object's `id` matches the original `keyId`, including fragments and resolved to absolute URIs**; mismatch ⇒ *key not matching*.
9. `publicKeyPem` is PEM (PKCS-1 or X.509 SPKI; auto-detect).

Other CG guidance directly relevant to a relay:

* **§3.1 Authorized fetch / secure mode** — some servers require signatures on *all* GETs; for public data they generally only reject blocked domains.
* **§3.2 Instance actor** — signed fetches deadlock (A fetches B's actor signed as alice; B needs alice's key, fetches A signed as bob; …). Servers with authorized fetch "often use an instance actor to sign object fetches… that doesn't require an HTTP Signature to be fetched." ⇒ **A relay MUST serve its actor document (and its key) without requiring a signature**, or authorized-fetch peers will deadlock.
* **§3.3 Handling `Delete`s of actors** — (1) try normal verification; (2) "If the signature's `keyId` doesn't match the `Delete`'s `object` or its server's instance actor, discard the `Delete`… *there is no standard process for identifying a given server's instance actor! If in doubt, do not process the activity.*"; (3) if fetching `keyId` returns **410**, the actor is deleted ⇒ **process** the Delete; (4) if it returns **404**, ⇒ **do not** process.
* **§3.4 HTTP caching** — "include `Signature` in your `Vary` header for responses that depend on request signatures"; a consequence is that authorized-fetch objects generally can't be cached.
* **§3.5 Upgrading versions — "double-knocking"** — try one version; on 401 (or a failed inbound verification) try another; repeat. Version detection order: (a) is `Signature-Input` present? (b) is `hs2019` used? try `rsa-sha256`; (c) are `(request-target)`/`(created)`/`(expires)` pseudo-headers present? try `Date`/`Host` instead. Note the caveat that double-knocking works for inbox delivery because "they generally still *verify signatures* synchronously".
* **§3.6 Key rotation** — two styles: *signed* (send `Update` of the actor with the new key to all followers) and *blind* (don't, for plausible deniability). RFC 9421 §7.3.2 and §8.1 are cited.
* **§1.3** — as of 2024-03-16, of 16 surveyed projects covering 96% of registered users, **all** support cavage HTTP Signatures; "cavage-12 is still the most commonly supported version in the fediverse by far"; all but one support `hs2019`.

### 3.3 Mastodon's outbound legacy signature — the de-facto wire shape **[IMPL]**

`app/lib/http_signature_draft.rb` (main):

```ruby
REQUEST_TARGET = '(request-target)'
def request_target(verb, url)
  url.query.nil? ? "#{verb} #{url.path}" : "#{verb} #{url.path}?#{url.query}"
end
def sign(signed_headers, verb, url)
  signed_headers = signed_headers.merge(REQUEST_TARGET => request_target(verb, url))
  signed_string  = signed_headers.map { |k, v| "#{k.downcase}: #{v}" }.join("\n")
  algorithm      = 'rsa-sha256'
  signature      = Base64.strict_encode64(@keypair.sign(OpenSSL::Digest.new('SHA256'), signed_string))
  "keyId=\"#{@key_id}\",algorithm=\"#{algorithm}\",headers=\"#{signed_headers.keys.join(' ').downcase}\",signature=\"#{signature}\""
end
```

`app/lib/request.rb` (main) sets `User-Agent`, `Host`, `Date`, `Accept-Encoding: gzip` (unless HEAD), adds `Digest: SHA-256=<b64>` when there is a body, and then signs **`headers.keys - %w(User-Agent Accept-Encoding Accept)`**. So a typical Mastodon delivery POST signs `host date digest content-type (request-target)`, and a typical GET signs `host date (request-target)`.

Key observations for an auditor:

* Mastodon emits `algorithm="rsa-sha256"` — the value draft-12's own registry marks **deprecated** — and never `hs2019`.
* Mastodon puts `(request-target)` **last** in the `headers` list (it's merged in after the real headers), which is legal (order is signer-chosen) but differs from most other implementations that put it first.
* Mastodon's `(request-target)` **includes the query string**. Its *verifier* accepts both with and without query for compatibility (see §4.2).
* No `created`/`expires` parameters are emitted outbound; freshness comes from the signed `date` header.
* `keyId` = `Keypair#full_uri` = `<actor uri><local_fragment>` (e.g. `https://host/actor#main-key`).

### 3.4 Mastodon's outbound RFC 9421 (fallback only) **[IMPL]**

```ruby
# app/lib/request.rb (main)
def perform
  response = perform_cavage_signed_request
  if @signing_keypair.present? && [400, 401].include?(response.code)
    response = perform_rfc9421_signed_request
  end
  ...
end

def perform_rfc9421_signed_request
  headers = @headers
  headers = headers.merge('content-digest' => "sha-256=:#{OpenSSL::Digest.base64digest('sha256', @options[:body])}:") if @options[:body]
  client = http_client
  if @signing_keypair.present?
    client = client.use(http_signature: {
      key: @signing_keypair.linzer_private_key,
      covered_components: @options.key?(:body) ? %w(@method @target-uri content-digest) : %w(@method @target-uri),
    })
  end
  client.request(@verb, @url.to_s, @options.merge(headers:))
end
```

Linzer 0.8.1 `Signer.populate_parameters` adds only `created` (defaults to `Time.now.getutc.to_i`) and `keyid` (from the key); `label` defaults to `sig1`; any other parameter must be passed explicitly via `params:`. Mastodon passes no `params:`.

⇒ **Mastodon ≥ 4.7 outbound RFC 9421 request:**

```http
Signature-Input: sig1=("@method" "@target-uri" "content-digest");created=1783368000;keyid="https://mastodon.example/actor#main-key"
Signature: sig1=:<base64>:
Content-Digest: sha-256=:<base64>:
```

No `alg`, no `tag`, no `nonce`, no `expires`. Note also that Mastodon's RFC 9421 path sets `content-digest` but **does not add `content-type` to the covered components**, even though RFC 9530 §6.3 warns that leaving representation metadata unsigned permits a tampering/DoS vector.

### 3.5 FEP-e2ce — proposed (never finalised) hardening rules **[FEP-DRAFT, off-index]**

Source: https://codeberg.org/aumetra/fep/raw/branch/fep-e2ce/fep/e2ce/fep-e2ce.md — front matter `status: DRAFT`, `dateReceived: 2024-02-02`. **Not present in the FEP repo's FINAL or DRAFT indices**; it lives only in the author's fork, and several sections are marked `[TODO]`. The CG report credits its authors and calls it "a similar standardized profile". Treat as *informative aspirational guidance*, never as a conformance target.

Its proposed validator rules (verbatim intent):

* **MUST** reject with **401** when: `Host` header does not match the server's host; `Date` older than **300 seconds**; `Digest` has no matching hash; `Signature` contains a **non-URI** key ID; `Signature` did not cover `Host`, `Date`, `Digest`.
* **MAY** reject with **403** when the signature's authority is not allowed to interact (footnote: to avoid leaking block state, respond `201` for `/inbox` and `404` for other GETs).
* **MAY** reject with **401** when the signature is invalid.
* **MUST** reject with **406** when the algorithm descriptor is invalid, or `Digest` offers no supported algorithm.
* **MUST NOT** process the payload when the signature is invalid or the `publicKey` fetch failed.
* Cryptosuites: **MUST** support Ed25519 (recommended) and RSA-PKCS#1v1.5-SHA256 (legacy); **MUST NOT** support RSA-PKCS#1v1.5-**SHA1**; **MUST NOT** support symmetric algorithms such as HMAC (rationale: useless where the key is public, plus JWT-style key-confusion attacks).
* Requester **MUST** send `Host`, `Date` (or `(created)`), `Signature`, and for bodied requests `Content-Type` + `Digest`.
* `publicKey[id]` **MUST** be a valid URI and **MUST** have the **same authority as the actor `id`**.
* RSA key size: **SHOULD NOT** use < 2048 bits; **SHOULD** reject > 8192 bits (DoS via unreasonable RSA components).
* Resource exhaustion: implement an actor-document size limit. Inverse-Slowloris: fetch keys in the background / use async I/O with rate limiting (ref: advisory SIF-2023-001).
* Status-code mapping table: `406` unsupported algorithm · `403` invalid key ID origin · `401` invalid signature.

### 3.6 The Activity-Relay profile **[PROJ]**

Source: https://github.com/thystra/Activity-Relay/blob/master/docs/HTTP-MESSAGE-SIGNATURES.md — **project documentation, no standards status**. This is the only documented source for `tag="activitypub"`.

* Modern profile uses the existing RSA actor key with `rsa-v1_5-sha256`. "**The signature label and application tag are both `activitypub`.**"
* Authorized-fetch **GET** covers, in order: `@method`, `@authority`, `@target-uri`, `date`.
* Delivery **POST** covers, in order: `@method`, `@authority`, `@target-uri`, `content-digest`, `content-type`, `date`.
* "The exact wire authority, including a non-default port, is used. Modern signatures include `created`, `keyid`, `alg`, `tag`, and a random nonce."
* RFC 9530: POST bodies use dictionary member `sha-256` over the **exact content bytes**; verification accepts other dictionary algorithms but requires and **constant-time compares** the `sha-256` member. Stale legacy `Digest`/`Signature` material is removed before signing. GETs carry no content digest.
* Inbound verifier requires: HTTP `POST`; the configured public scheme and exact authority; **exactly one signature carrying `tag="activitypub"`**; `keyid`, `created`, and nonce parameters; `rsa-v1_5-sha256`; every required POST component; `created` **no older than 5 minutes** and **no more than 30 seconds in the future**; non-expired `expires` when supplied; a valid RSA signature; a matching `sha-256` digest; and an **atomic nonce reservation**. Extra covered components allowed; **duplicate covered components rejected**.
* "The nonce is reserved only after both cryptographic signature verification and body-digest verification succeed. This prevents unauthenticated requests from burning a valid sender's nonce." Redis stores only a SHA-256-derived key over (key ID, nonce); default replay-marker lifetime **10 minutes**.
* Actor binding: key owner **and** resolved actor ID must match the activity's `actor` URL after scheme/authority case normalisation. Key resolver requires: non-empty actor ID; embedded RSA public key; **fetched public-key ID exactly equals `keyid`**; non-empty key owner; parseable RSA key.
* Runtime selection: RFC 9421 verification is chosen whenever `Signature-Input` is present (**including an empty/malformed one**), and once chosen "verification failure is terminal for that request; Activity-Relay does not fall back to the legacy parser."
* Outbound negotiation (`dual`): capability evidence is **origin- and scope-specific** (fetch ≠ delivery); positive RFC 9421 evidence expires after 14 days, negative after 1 day; an unknown **fetch** plan tries RFC 9421 first with one legacy fallback allowed after an explicit legacy `Signature` challenge or a bounded HTTP 400 signal; an unknown **delivery** plan stays legacy and **never** has a fallback ("preventing blind duplicate POST delivery"); transport errors, 5xx, timeouts, DNS failures and arbitrary response text never authorise fallback.
* The same doc states the two grammars both use a field named `Signature` and are incompatible, so Activity-Relay "does not place both forms in one request."

> **Audit consequence (highest severity):** the Activity-Relay inbound rule set ("exactly one signature carrying `tag="activitypub"`", "nonce parameters [required]", "`created` no older than five minutes and no more than thirty seconds in the future") is **strictly incompatible with Mastodon ≥ 4.7's outbound RFC 9421** (no `tag`, no `nonce`, and `created` allowed up to 12h old by Mastodon's own verifier). If cf-activity-relayap enforces that rule set on *every* inbound RFC 9421 request, Mastodon's double-knock retry will be rejected. RFC 9421 §1.4 permits this (it's an application profile) but §7.4.1 warns that consistently failing signatures push operators to disable checks; and FEP-ae0c's whole premise is interop with Mastodon. The auditor should determine empirically whether the relay's `tag`/`nonce` requirements are *required* or *preferred*, and whether there is any sender-capability discrimination.

---

## 4. Mastodon's verification rules **[IMPL]** + docs

Primary sources:
* Docs: https://docs.joinmastodon.org/spec/security/ (page footer: "Last updated July 20, 2026")
* `FEDERATION.md`: https://github.com/mastodon/mastodon/blob/main/FEDERATION.md
* Code (main = 4.7.0-dev/5.0 line): `app/lib/signed_request.rb`, `app/controllers/concerns/signature_verification.rb`, `app/lib/request.rb`, `app/lib/http_signature_draft.rb`, `app/models/keypair.rb`, `app/controllers/activitypub/inboxes_controller.rb`, `app/lib/activitypub/activity.rb`
* Code at tags `v4.4.0`, `v4.5.0`, `v4.5.8`, `v4.6.0` for version boundaries

### 4.1 Version matrix (authoritative, from Mastodon's own `FEDERATION.md`)

| Mastodon version | draft-cavage-12 | RFC 9421 |
|---|---|---|
| v4.4.0 (EOL 2026-12-17) | `rsa-sha256` inbound **and** outbound | **No** (per FEDERATION.md) |
| v4.5.0 | `rsa-sha256` inbound and outbound | `rsa-v1_5-sha256` **inbound** |
| v4.6.0 | `rsa-sha256` inbound and outbound | `rsa-v1_5-sha256` **inbound** |
| v4.7.0 | `rsa-sha256` inbound and outbound | `rsa-v1_5-sha256` **and** `ed25519` inbound; `rsa-v1_5-sha256` **outbound as a fallback** |
| v5.0.0 | `rsa-sha256` inbound and outbound | `rsa-v1_5-sha256`, `ed25519`, `ml-dsa-44` inbound; `rsa-v1_5-sha256` outbound as fallback |

Embedded-signature matrix (same file):

| Mastodon version | Linked Data Signatures | FEP-8b32 Object Integrity Proofs |
|---|---|---|
| v4.4.0 / v4.5.0 / v4.6.0 | `RsaSignature2017` inbound and outbound | No |
| v4.7.0 | `RsaSignature2017` inbound and outbound | **top-level** `eddsa-jcs-2022` or `mldsa44-jcs-2024` **inbound** |
| v5.0.0 | `RsaSignature2017` inbound and outbound | top-level `eddsa-jcs-2022` or `mldsa44-jcs-2024` inbound |

FEP support per `FEDERATION.md`: FEP-67ff, FEP-f1d5, FEP-8fcf (followers-collection sync), FEP-5feb, FEP-044f (quote posts), FEP-3b86 (activity intents), **FEP-521a** ("starting with Mastodon 4.7, we support RSA and Ed25519 keys exposed through FEP-521a, but we do not expose our keys this way"), **FEP-8b32** ("starting with Mastodon 4.7… but we do not emit any Object Integrity Proof").

⚠️ **Documented discrepancy — report it, don't resolve it silently.** `docs.joinmastodon.org/spec/security/` says:

> "4.4.0 – added support for validating `rsa-v1_5-sha256` signatures, **but not enabled by default**; 4.5.0 – enabled support… by default; 4.7.0 (unreleased) – added support for validating `ed25519` signatures, and added signing outgoing requests using RFC9421 as fallback for requests that fail with **400 or 401** with cavage draft signatures."

I confirmed this in source: `v4.4.0/app/lib/signed_request.rb` gates the RFC 9421 path behind `Mastodon::Feature.http_message_signatures_enabled? && request.headers['signature-input'].present?`; `v4.5.0` drops the feature-flag check. So **4.4.0 has the code but it is off by default** — FEDERATION.md's "No" describes default behaviour, the docs page describes capability. Both are accurate in their own frame; an audit finding should cite the distinction rather than call either wrong.

Also note the same docs page still says, under "Mastodon has the following requirements for RFC9421-compatible signatures": "The only supported algorithm is still RSASSA-PKCS1-v1_5 Using SHA-256" — which the 4.7.0 line in the *same page's* version history contradicts. The **source** is authoritative: `Keypair#linzer_public_key` dispatches on key type to `Linzer.new_rsa_v1_5_sha256_public_key`, `Linzer.new_ed25519_public_key`, or `Linzer.new_ml_dsa_44_key`.

### 4.2 Legacy (draft-cavage) rules — `SignedRequest::HttpSignature` (main)

Constants: `EXPIRATION_WINDOW_LIMIT = 12.hours`, `CLOCK_SKEW_MARGIN = 1.hour`.

| Rule | Exact code / behaviour |
|---|---|
| Required parameters | `REQUIRED_PARAMETERS = %w(keyId signature)`; missing ⇒ `"Incompatible request signature. … are required"` |
| Accepted algorithms | `%w(rsa-sha256 hs2019).include?(signature_algorithm)`; anything else ⇒ `'Unsupported signature algorithm (only rsa-sha256 and hs2019 are supported)'`. Default when `algorithm` is absent = **`hs2019`** |
| Actual crypto | Always `keypair.public_key.verify(OpenSSL::Digest.new('SHA256'), signature, signed_string)` — i.e. **RSA + SHA-256 regardless of the declared algorithm**. `hs2019` therefore does *not* mean SHA-512 in Mastodon |
| Default `headers` | `signature_params.fetch('headers', signature_algorithm == 'hs2019' ? '(created)' : 'date')`, then `.downcase.split` — matches draft-12 §2.1.6 |
| Coverage rule 1 | **MUST** include `date` **or** `(created)` — else `'Mastodon requires the Date header or (created) pseudo-header to be signed'` |
| Coverage rule 2 | **MUST** include `(request-target)` **or** `digest` — else `'Mastodon requires the Digest header or (request-target) pseudo-header to be signed'` |
| Coverage rule 3 (GET) | **MUST** include `host` — else `'Mastodon requires the Host header to be signed when doing a GET request'` |
| Coverage rule 4 (POST) | **MUST** include `digest` — else `'Mastodon requires the Digest header to be signed when doing a POST request'` |
| Pseudo-header guards | `(created)`/`(expires)` in `headers` with `algorithm != hs2019` ⇒ `'Invalid pseudo-header (created) for rsa-sha256'`; present but the corresponding parameter blank ⇒ `'Pseudo-header (created) used but corresponding argument missing'` |
| Body digest | Only checked **if** `digest` is in the signed headers. `Digest` header must exist (`'Digest header missing'`). Parsed by splitting on `,` then on the first `=`, key lowercased. **Only `sha-256` is accepted** (`"Mastodon only supports SHA-256 in Digest header. Offered algorithms: …"`). Must equal `Digest::SHA256.base64digest(request.raw_post)`. Value must be strict-decodable Base64 and **exactly 32 bytes** |
| `(request-target)` reconstruction | First attempt: `"#{method.downcase} #{request.original_fullpath}"` (**includes query**). On failure, retried with `request.path` only — comment: *"Current versions of Mastodon incorrectly omit the query string from the (request-target) pseudo-header. Therefore, temporarily support such incorrect signatures for compatibility. TODO: remove eventually some time after release of the fixed version"* |
| Time window | `created_time` = `created` param if `hs2019` and present, else `Time.httpdate(Date header)`. `expires_time` = `expires` param if present. Then: `expires_time ||= created_time + 5.minutes`; `expires_time = min(expires_time, created_time + 12.hours)`; **reject if `created_time > now + 1.hour`**; **reject if `now > expires_time + 1.hour`** ⇒ `'Signed request date outside acceptable time window'` |

Net effect of the time window: **default acceptance is `created` within [now − 5 min − 1 h, now + 1 h]**, i.e. ≈65 minutes of backwards slack unless the signer supplies `expires`; and even with `expires`, the window is clamped to at most `created + 12 h` and given +1 h skew tolerance.

### 4.3 RFC 9421 rules — `SignedRequest::HttpMessageSignature` (main)

| Rule | Exact code / behaviour |
|---|---|
| Selection | `if request.headers['signature-input'].present?` → RFC 9421 path, else cavage path |
| Required parameters | `REQUIRED_PARAMETERS = %w(keyid created)` |
| Parsing | `Linzer::Signature.build({'signature-input' => …, 'signature' => …})` over `Linzer::Message.new(request.rack_request)` |
| Multiple signatures | Linzer `Signature.build` raises `"Multiple signatures found but none was selected."` when `input.size > 1` and no `label:` is given; Mastodon passes no label ⇒ **exactly one signature supported**, matching the docs' "Only a single signature is supported" |
| Algorithm | `algorithm_supported?` returns **`true` unconditionally**, with the comment *"This method can lie as we only support one specific algorith for now. But HTTP Message Signatures do not need to specify an algorithm (as this can be inferred from the key used). Using an unsupported algorithm will fail anyway further down the line."* ⇒ **`alg` is neither required nor checked**; the algorithm is fixed by `Keypair#linzer_public_key` (key-type dispatch). Linzer's `Key` base class defines no `validate_signature_parameters`, so no `alg` cross-check happens there either |
| Coverage rule 1 | `created` parameter **MUST** be present — `'Mastodon requires the (created) parameter to be signed'` |
| Coverage rule 2 | components **MUST** include both `@method` and `@target-uri` — `'Mastodon requires the @method and @target-uri derived components to be signed'` |
| Coverage rule 3 (POST) | signed headers (components not starting with `@`) **MUST** include `content-digest` — `'Mastodon requires the Content-Digest header to be signed when doing a POST request'` |
| Body digest | Only if `content-digest` is covered. Header must exist. Parsed with `Starry.parse_dictionary`; **must contain key `sha-256`** (`"Mastodon only supports SHA-256 in Content-Digest header. Offered algorithms: …"`); `Base64.strict_encode64(digests['sha-256'].value)` must equal `Digest::SHA256.base64digest(request.raw_post)`. A Starry parse error ⇒ `Mastodon::MalformedHeaderError` ⇒ **HTTP 400** with `'Content-Digest could not be parsed. It does not contain a valid RFC8941 dictionary.'` |
| Time window | `created_time` from `created`; `expires_time` from `expires` if present; same `matches_time_window?` as legacy (default `created + 5 min`, clamp `created + 12 h`, ±1 h skew) |
| `tag` | **Not read anywhere.** |
| `nonce` | **Not read anywhere. No replay protection beyond the time window.** |
| `expires` | Read and honoured (clamped/skewed as above). |

Docs-stated requirement list (https://docs.joinmastodon.org/spec/security/#http-message-signatures), verbatim:

> * Only a single signature is supported
> * The `created` parameter MUST be present
> * The `@method` and `@target-uri` "derived components" MUST be signed
> * A `Content-Digest` header (RFC9530) MUST be present and signed
> * The only supported algorithm is still RSASSA-PKCS1-v1_5 Using SHA-256

Example given in the docs:

```http
Signature-Input: sig1=("@method" "@target-uri" "content-digest");created=1748341414;keyid="https://my.example.com/actor#main-key"
Signature: sig1=:Y2FiYW...IxNGRiZDk4ZA==:
```

### 4.4 Key fetching, rotation, revocation, expiry — `SignatureVerification` (main)

Flow of `signed_request_actor`:

1. `raise 'Request not signed'` unless the `Signature` header is present (**note: `signed_request?` tests `Signature`, not `Signature-Input`** — an RFC 9421 request with `Signature-Input` but no `Signature` is treated as unsigned, which is correct per RFC 9421 §4).
2. `keypair_from_key_id`:
   * `key_id` starting with `acct:` ⇒ domain taken from after `@`; resolved via WebFinger/`ResolveAccountService` ("This is legacy and can't let us pick a specific key, so pick the first").
   * otherwise, if not a local URI: `Keypair.from_keyid(key_id)` from cache; on miss, `ActivityPub::FetchRemoteKeyService.new.call(key_id, suppress_errors: false)`.
   * Before either: `domain_not_allowed?(domain)` ⇒ **HTTP 403**.
3. `check_keypair_validity!`: `'Key … is revoked'` if `keypair.revoked?`; `'Key … has expired'` if `keypair.expired?`.
4. `signed_request.verified?(keypair)`.
5. **On failure, one key refresh** through a circuit breaker, then re-verify:
   * `keypair_refresh_key!`: if the actor `possibly_stale?` ⇒ full `actor.refresh!`; else `ActivityPub::FetchRemoteActorService.new.call(actor.uri, only_key: true, suppress_errors: false)`. Then look up the keypair **by the original `keypair.uri`**; fall back to `Keypair.from_legacy_account(actor, uri: keypair_uri)` if `actor.public_key` is present.
   * Circuit breaker: `Stoplight("source:#{request.remote_ip}", cool_off_time: 5.minutes, threshold: 1, tracked_errors: [HTTP::Error, OpenSSL::SSL::SSLError])` — **one** tracked error from an IP trips it for 5 minutes ⇒ **HTTP 503** `'Fetching attempt skipped because of recent connection failure'`.
6. Second failure ⇒ `fail_with!` ⇒ **HTTP 401**.

`ActivityPub::FetchRemoteKeyService` (main) requirements — this is Mastodon's authoritative key-resolution contract:

* Fetch the key URI; must be JSON; **must have a supported JSON-LD context**.
* If the document is an actor type ⇒ read keys from the actor document directly.
* Otherwise it must be a key object: `type == 'Multikey'` requires `@context` to include `https://www.w3.org/ns/cid/v1` and the object to have `publicKeyMultibase` **and** `controller`; the legacy form requires `publicKeyPem` **and** `owner` (plus a supported security context).
* Then fetch `controller`/`owner`; it must have a supported context and an expected actor type.
* **Bidirectional confirmation**: `'publicKey id for <owner> does not correspond to <key id>'` unless — for `Multikey` — `as_array(owner['assertionMethod'])` includes the key `id`, or — for the legacy form — `as_array(owner['publicKey'])` includes the key `id`.
* Errors raise `ActivityPub::FetchRemoteKeyService::Error` unless `suppress_errors`.

`Keypair` model (main): types `rsa: 0`, `ed25519: 1`, `'ml-dsa-44': 2`; `revoked` boolean; `expires_at` datetime; scopes `unexpired` / `usable`; local keys use `local_fragment` matching `/\A#[A-Z0-9-]+\Z/i` and `full_uri = uri_for(account) + local_fragment`; remote keys must have a unique `uri`.

**Audit consequence for a relay:** Mastodon will re-fetch your actor document when your signature does not verify against its cached key. That means (a) **blind key rotation works** with Mastodon as long as the new key is published at the *same* `keyId` URI, and (b) if your relay serves a *stale* actor document from a cache/CDN, Mastodon's refresh will fetch the stale key and then permanently 401 you until the cache expires. Actor-document caching therefore has a direct correctness impact on key rotation (see §8.2).

### 4.5 HTTP status codes Mastodon returns from the inbox

From `signature_verification.rb` + `inboxes_controller.rb` (main):

| Condition | Status |
|---|---|
| Success (activity queued) | **202** (`head 202`) |
| `request.content_length > ActivityPub::Activity::MAX_JSON_SIZE` (1 MiB) | **413** |
| `Delete`/`Update` whose `actor == object` and the actor is unknown locally | **202** (silently skipped, `skip_unknown_actor_activity`) |
| `Mastodon::MalformedHeaderError` (e.g. unparseable `Content-Digest`) | **400** |
| Any `Mastodon::SignatureVerificationError` (unsigned, bad params, bad algorithm, outside time window, insufficient coverage, digest mismatch, crypto failure, key not found, revoked/expired key) | **401** (default) |
| `domain_not_allowed?` on the `keyId` domain | **403** |
| `Mastodon::HTTP_CONNECTION_ERRORS` / `UnexpectedResponseError` while fetching the key | **503** |
| Stoplight red light | **503** |
| `Mastodon::PrivateNetworkAddressError` | surfaces as a `SignatureVerificationError` ⇒ **401** with `"Requests to private network addresses are disallowed (tried to query <host>)"` |

The failure body is JSON: `{ "error": "<message>" }` (`render json: signature_verification_failure_reason, status: …`).

### 4.6 What Mastodon requires of inbound activities (relay-relevant)

* **Size**: `ActivityPub::Activity::MAX_JSON_SIZE = 1.megabyte` ⇒ 413 above it. `FEDERATION.md` "Size limits" table: *Serialized JSON-LD — 1MB — **Activity is rejected/dropped***. Other limits in that table: profile-field name/value 2047 (truncated), ≤50 profile fields (truncated), ≤500 poll options (truncated), `preferredUsername` ≤2048 (**actor rejected**), `name` ≤2048 (truncated), `summary` ≤20 kB (truncated), `attributionDomains` ≤256 (truncated), `alsoKnownAs` ≤256 (truncated), emoji shortcode ≤2048 (**emoji rejected**), media/avatar/header descriptions ≤10000 (truncated), featured-collection `name` ≤256 / `summary` ≤2048 (truncated).
* **Addressing / visibility** (docs, "Mentions for addressing and notifications"): `public` = `as:Public` in **`to`**; `unlisted` = `as:Public` in **`cc`**; `private` = followers collection in `to`/`cc` without `as:Public`; `limited` = actors in `to`/`cc` at least one of which is not `Mention`ed in `tag`; `direct` = all actors in `to`/`cc` are `Mention`ed in `tag`. `ActivityPub::TagManager#public_collection?` accepts the exact IRI `https://www.w3.org/ns/activitystreams#Public` **or** the compacted forms `as:Public` / `Public`.
* **Relay handling** — `ActivityPub::ProcessCollectionService` (v4.5.8; on main this logic moved but the semantics are unchanged):
  * If the JSON has a `signature` hash, Mastodon compacts the JSON-LD, then — when `@json['actor'] != @account.uri` (`different_actor?`) — calls `verify_account!`, which sets `@options[:relayed_through_actor] = @account` (the HTTP signer) and replaces `@account` with the **LD-signature creator**. If LD verification fails, `@account = nil` and the payload is dropped.
  * `domain_not_allowed?(@json['signature']['creator'])` is checked before verification.
  * After verification, `patch_for_forwarding!` runs and the `signature` is **deleted** unless `safe_for_forwarding?` — i.e. Mastodon re-forwards the *original* document when JSON-LD compaction would break other implementations.
  * Suspended actors may still send `Delete`, `Reject`, `Undo`, `Update` (`activity_allowed_while_suspended?`).
  * Collections: `Collection`/`CollectionPage` ⇒ process `items`; `OrderedCollection`/`OrderedCollectionPage` ⇒ process `orderedItems`; otherwise process the single activity.
* **`Announce` from a relay** — `ActivityPub::Activity::Announce`: `return if requested_through_relay?`, where `requested_through_relay?` is `@options[:relayed_through_actor] && Relay.find_by(inbox_url: …)&.enabled?` **or** `Relay.find_by(inbox_url: @account.inbox_url)&.enabled?`. So an `Announce` arriving *from a subscribed relay* is deliberately **not** turned into a boost. Otherwise `related_to_local_activity?` must hold (`followed_by_local_accounts? || requested_through_relay? || reblog_of_local_status?`) or the payload is rejected.
* **`Accept` of a relay `Follow`** — `ActivityPub::Activity::Accept#perform` checks `relay_follow?` **first**: `Relay.find_by(follow_activity_id: object_uri)`, where `object_uri = value_or_id(@json['object'])`. ⇒ **The `Accept.object` MUST be, or MUST embed an object whose `id` is, the exact `id` of the `Follow` activity the subscriber sent.** On match: `relay.update!(state: :accepted)`. If it doesn't match, Mastodon falls through to ordinary follow-request handling and the relay stays `pending` forever.
* **`Reject`** ⇒ `Relay` state `rejected` (via the analogous path); ActivityPub §7.7 says the server **MUST NOT** add the actor to the Following Collection.
* **`Undo(Follow)` for unsubscribe** — `Relay#disable!` sends `Undo` with an **embedded** Follow object `{id: follow_activity_id, type: 'Follow', actor: …, object: <Public>}`. Mastodon's `Activity::Undo` handles both an embedded object (`case @object['type']`) and a bare reference (`when nil` ⇒ `handle_reference`, which guesses).
* **`Move`** — `Activity::Move`: requires `origin_account.uri == object_uri`; fetches `target`; **requires `target_account.also_known_as.include?(origin_account.uri)`**; 7-day processing cooldown per account (`move_in_progress:<id>`).
* **`Delete`** — if `@account.uri == object_uri` ⇒ delete the account; otherwise create a `Tombstone` for the object URI and remove the status. Guards on `non_matching_uri_hosts?(@account.uri, object_uri)`.
* **Delivery-failure tracking** — `DeliveryFailureTracker::FAILURE_THRESHOLDS = { days: 7, minutes: 5 }`: 7 distinct failing days (or 5 failing minutes at minute resolution) ⇒ `UnavailableDomain` created, and `DeliveryFailureTracker.without_unavailable(urls)` filters that host out of future deliveries. `InboxesController#upgrade_account` calls `DeliveryFailureTracker.reset!(signed_request_actor.inbox_url)` on every successfully signed inbound POST. ⇒ **A relay that 401s or 5xx's Mastodon for 7 days gets silently unsubscribed by Mastodon.**
* **Secure mode / limited federation mode** (docs): "all cross-server HTTP requests to it must be signed (in other words, even `GET` requests to public resources)"; Mastodon uses "a dedicated system actor to sign such HTTP requests". Limited federation mode = allowlist only.
* **`Collection-Synchronization`** header (docs, FEP-8fcf): same syntax as `Signature`, attributes `collectionId` (**MUST** be the sender's followers collection), `url` (**MUST** reside on the same domain as the actor, **SHOULD** be accessible only via signed query), `digest` = hex of XORed SHA-256 digests of each follower id. Parsed by `InboxesController#process_collection_synchronization` with `SignatureParser`; disabled by `DISABLE_FOLLOWERS_SYNCHRONIZATION=true`. A relay generally should not emit this (it has no followers-collection semantics), but must not choke on receiving it.

### 4.7 Mastodon's relay client behaviour (what a relay server will actually receive) **[IMPL]**

`app/models/relay.rb` (main):

* States: `idle: 0, pending: 1, accepted: 2, rejected: 3`; `scope :enabled, -> { accepted }`; `alias enabled? accepted?`.
* `enable!` builds:

```json
{
  "@context": "https://www.w3.org/ns/activitystreams",
  "id": "<generated payload URI>",
  "type": "Follow",
  "actor": "<instance actor URI>",
  "object": "https://www.w3.org/ns/activitystreams#Public"
}
```

  delivered by `ActivityPub::DeliveryWorker.perform_async(payload, some_local_account.id, inbox_url)` where `some_local_account = Account.representative` (the **instance actor**). `generate_uri_for(nil)` = `URI.join(root_url, 'payloads', SecureRandom.uuid)`.
* `disable!` sends `Undo` with the embedded Follow (shape above) and resets state to `idle`, clearing `follow_activity_id`.
* `inbox_url` is validated `presence: true, uniqueness: true, url: true` and normalised by `.strip`.
* Accepts are delivered *to Mastodon* by the relay; Mastodon's own Accepts (as a normal server) go to `follow_request.account.inbox_url` — the actor's own `inbox`, not `sharedInbox`. `Account#preferred_inbox_url = shared_inbox_url.presence || inbox_url` is what Mastodon uses for *bulk* delivery.

### 4.8 Mastodon outbound HTTP client limits (what a relay must survive) **[IMPL]**

`app/lib/request.rb` (main):

* `TIMEOUT = { connect_timeout: 5, read_timeout: 10, write_timeout: 10, read_deadline: 30 }`; comment: "We enforce a 5s timeout on DNS resolving, 5s timeout on socket opening and 5s timeout on the TLS handshake, meaning the worst case should take about 15s in total."
* Redirects: `follow: { max_hops: 3 }`.
* `User-Agent` = `Mastodon::Version.user_agent`; `Accept-Encoding: gzip` unless HEAD.
* **Response body limit**: `Request::ClientLimit#body_with_limit(limit = 1.megabyte)` — raises `Mastodon::LengthValidationError` if the body exceeds it, and `require_limit_not_exceeded!` rejects up-front when `Content-Length` alone exceeds the limit. ⇒ **A relay's actor document and any object it serves should be ≤ 1 MiB or Mastodon will refuse to read it.**
* **SSRF protection**: `Request::Socket.check_private_address(address, host)` raises `Mastodon::PrivateNetworkAddressError` if `PrivateAddressCheck.private_address?(addr)`, unless `Rails.env.development?` or the address is in `Rails.configuration.x.private_address_exceptions`. DNS resolution is capped at 2 IPv6 + 2 IPv4 addresses, with a 5 s resolver timeout, and **every** resolved address is checked before connecting. `ProxySocket` disables the check (proxies are usually local).
* **Hidden services**: `.onion`/`.i2p` hosts raise `Mastodon::HostValidationError, 'Instance does not support hidden service connections'` unless `x.access_to_hidden_service`.
* URL validation: `Request.valid_url?` requires scheme in `%w(http https)` and a present host.

### 4.9 Mastodon audit checklist

| # | Check | Source |
|---|---|---|
| M1 | Relay responds **202** (not 200/201) to accepted inbox POSTs | `InboxesController#create` `head 202`; ActivityPub §7 implies POST-to-inbox |
| M2 | Relay returns **413** for bodies over its own limit, and that limit is ≤ 1 MiB if it wants Mastodon to be able to *fetch* from it | Mastodon `MAX_JSON_SIZE`, `body_with_limit` |
| M3 | `Accept` for a relay-subscription `Follow` carries `object.id` == the received `Follow.id` (URI or embedded) | `Activity::Accept#relay` |
| M4 | Relay does **not** require LD Signatures / FEP-8b32 proofs from Mastodon publishers (Mastodon emits neither for normal delivery; it only emits `RsaSignature2017` for relay-destined public posts and `tootctl self-destruct`) | docs §ld; `FEDERATION.md` |
| M5 | If the relay *preserves* an incoming `signature` when forwarding byte-for-byte, it must not re-serialise the JSON (Mastodon's `safe_for_forwarding?` logic exists precisely because compaction breaks other servers) | `ProcessCollectionService` |
| M6 | Relay's actor document and key are fetchable **without** a signature | CG report §3.2 (deadlock avoidance) |
| M7 | Relay's actor/key documents are **< 1 MiB** and served with cache headers that don't outlive a key rotation | Mastodon `body_with_limit`; §8.2 |
| M8 | Relay does not 401/5xx Mastodon for ≥7 consecutive days unless it intends to be dropped | `DeliveryFailureTracker` |
| M9 | Relay accepts Mastodon's legacy signature with `(request-target)` **last** in `headers` and with `algorithm="rsa-sha256"` (a value draft-12 marks deprecated) | `http_signature_draft.rb` |
| M10 | Relay accepts `(request-target)` both **with and without** the query string (Mastodon's own verifier does, for compat) | `SignedRequest::HttpSignature#verified?` |
| M11 | If the relay requires `tag`/`nonce`/5-minute `created` windows on RFC 9421, it will reject Mastodon ≥4.7 outbound signatures | §3.4 vs §3.6 |
| M12 | Relay's `keyId`/`keyid` is an absolute URI whose document either is the actor or has `owner`/`controller` pointing back, with a **bidirectional** link (`publicKey[]`/`assertionMethod[]` containing the key id) | `FetchRemoteKeyService#confirmed_owner?`; CG §2.3 step 8 |
| M13 | Relay tolerates `acct:`-form `keyId` (legacy) | `keypair_from_key_id` |
| M14 | Relay tolerates Mastodon's 5-minute Stoplight: after one connection error from an IP, Mastodon returns 503 for 5 minutes without retrying | `STOPLIGHT_*` |

---

## 5. W3C ActivityPub semantics relevant to relays **[STD]**

Source: https://www.w3.org/TR/activitypub/ (W3C Recommendation, 23 January 2018). Errata: https://www.w3.org/wiki/ActivityPub_errata

### 5.1 There is no relay section

**Verified:** the string "relay" does not occur anywhere in the ActivityPub Recommendation. Relays are a deployed-practice extension described only by FEP-ae0c (§6.1). Everything below is the generic S2S machinery a relay must nonetheless satisfy.

### 5.2 Public collection (§5.6)

* The special collection identifier is **`https://www.w3.org/ns/activitystreams#Public`**.
* "Activities addressed to this special URI shall be accessible to all users, without authentication."
* **"Implementations MUST NOT deliver to the 'public' special collection; it is not capable of receiving actual activities."** ⇒ a relay MUST NOT attempt HTTP delivery to that IRI. (Note the tension with FEP-ae0c: a *subscriber* sends `Follow` with `object` = that IRI, but nobody ever POSTs to it.)
* "actors MAY have a `sharedInbox` endpoint which is available for efficient shared delivery of public posts (as well as posts to followers-only)".
* **Compaction note (normative-ish):** "Compacting an ActivityStreams object using the ActivityStreams JSON-LD context might result in `https://www.w3.org/ns/activitystreams#Public` being represented as simply `Public` or `as:Public` which are valid representations of the Public collection. Implementations which treat ActivityStreams objects as simply JSON rather than converting an incoming activity over to a local context using JSON-LD tooling should be aware of this and **should be prepared to accept all three representations**." ⇒ a relay comparing only the full IRI will mis-classify JSON-LD-compacting senders. Mastodon accepts all three.

### 5.3 sharedInbox and shared-inbox delivery (§4.1, §7.1.3)

* §4.1: `endpoints` is an optional actor property; "This mapping may be nested inside the actor document as the value or may be a link to a JSON-LD document with these properties." `endpoints.sharedInbox` = "An optional endpoint used for wide delivery of publicly addressed activities and activities sent to followers."
* §4.1 **[STD]**: "`sharedInbox` endpoints **SHOULD** also be publicly readable `OrderedCollection` objects containing objects addressed to the Public special collection. Reading from the `sharedInbox` endpoint **MUST NOT** present objects which are not addressed to the `Public` endpoint."
  * ⇒ **Direct audit item:** if the relay exposes a GET-able shared inbox, every item in it must be Public-addressed. A privacy-filtered *empty* collection satisfies this trivially.
* §7.1.3 **[STD]**: a server **MAY** collapse delivery to followers sharing a `sharedInbox`; **MAY** deliver Public-addressed objects to *all known* `sharedInbox` endpoints on the network; and origin servers sending publicly addressed activities to `sharedInbox` endpoints **MUST** still deliver to actors/collections otherwise addressed via `to`/`bto`/`cc`/`bcc`/`audience` that lack a `sharedInbox`.

### 5.4 Delivery mechanics (§7.1)

* Targets determined from `to`, `bto`, `cc`, `bcc`, `audience`.
* If a recipient is a `Collection`/`OrderedCollection`, the server **MUST** dereference it (with the user's credentials) and discover inboxes for each item. Servers **MUST limit the number of layers of indirection through collections** (which **MAY** be one).
* **Servers MUST de-duplicate the final recipient list.**
* **Servers MUST exclude actors from the list which are the same as the `actor` of the Activity** — "actors shouldn't have their own activities delivered to themselves." ⇒ for a relay, this is the spec hook for FEP-ae0c's "The relay MUST not send the relayed message to the originating relay client actor."
* "For federated servers performing delivery to a third party server, delivery **SHOULD** be performed asynchronously, and **SHOULD** additionally retry delivery to recipients if it fails due to network error."
* Attempts to deliver to an inbox on a non-federated server **SHOULD** result in **405 Method Not Allowed**.
* §7 preamble **[STD]**: "Servers performing delivery to the `inbox` or `sharedInbox` properties of actors on other servers **MUST** provide the `object` property in the activity: `Create`, `Update`, `Delete`, `Follow`, `Add`, `Remove`, `Like`, `Block`, `Undo`. Additionally, servers performing server to server delivery of the following activities **MUST** also provide the `target` property: `Add`, `Remove`."
* §7 preamble: "HTTP caching mechanisms [RFC7234] **SHOULD** be respected when appropriate, both when receiving responses from other servers as well as sending responses to other servers."
* §6 (C2S, but the bto/bcc rule is universal): "The server **MUST** remove the `bto` and/or `bcc` properties, if they exist, from the ActivityStreams object **before delivery**, but **MUST** utilize the addressing originally stored on the `bto`/`bcc` properties for determining recipients." §B.11: servers "should omit these properties during display as well."

### 5.5 Inbox (§5.2)

* The `inbox` **MUST** be an `OrderedCollection`.
* The server **SHOULD** filter content according to the requester's permission.
* **"The server MUST perform de-duplication of activities returned by the inbox… Such deduplication MUST be performed by comparing the `id` of the activities and dropping any activities already seen."**
* "The inboxes of actors on federated servers accepts HTTP POST requests… Non-federated servers **SHOULD** return a **405 Method Not Allowed** upon receipt of a POST request."
* §5 general: "An `OrderedCollection` **MUST** be presented consistently in **reverse chronological order**." The property used to determine order is an implementation detail, but "the ordering of elements must remain intact, with newer items first. A property which changes regularly, such a 'last updated' timestamp, should not be used."

### 5.6 Object identifiers and retrieval (§3.1, §3.2)

* §3.1 **[STD]**: "all objects distributed by the ActivityPub protocol **MUST** have unique global identifiers, unless they are intentionally transient". Identifiers must be either (1) publicly dereferencable URIs with authority belonging to the originating server ("Publicly facing content **SHOULD** use HTTPS URIs") or (2) explicit JSON `null`.
* §3.1 **[STD]**: "**Identifiers MUST be provided for activities posted in server to server communication**, unless the activity is intentionally transient." ⇒ every activity a relay fans out **MUST** carry an `id`.
* §3 **[STD]**: "Implementers **SHOULD** include the ActivityPub context in their object definitions. Implementers **MAY** include additional context as appropriate."
* §3 **[STD]**: "Servers **SHOULD** validate the content they receive to avoid content spoofing attacks. (A server should do something at least as robust as checking that the object appears as received at its origin, but mechanisms such as checking signatures would be better if available). **No particular mechanism for verification is authoritatively specified by this document.**" ⇒ this is the spec basis for requiring HTTP signatures on inbound activities, and the reason a relay that fans out unverified content is spec-permitted-but-discouraged.
* §3.2 **[STD]**: servers **MAY** use content negotiation but **MUST** present the ActivityStreams representation in response to `application/ld+json; profile="https://www.w3.org/ns/activitystreams"`, and **SHOULD** also present it in response to `application/activity+json`. "**The client MUST specify an `Accept` header with the `application/ld+json; profile="https://www.w3.org/ns/activitystreams"` media type** in order to retrieve the activity." Servers **MAY** implement other behaviour for non-compliant requests; **SHOULD** fail unauthorized requests with the appropriate code or **403**, and **MAY** use **404** where existence is private.

### 5.7 Announce (§7.11, §5.8)

* §7.11 **[STD]**: "Upon receipt of an `Announce` activity in an **inbox**, a server **SHOULD** increment the object's count of shares by adding the received activity to the `shares` collection if this collection is present." That is the *entire* normative content — the spec says nothing about re-distribution, wrapping, or relaying.
* §5.8: every object **MAY** have a `shares` collection, which **MUST** be a `Collection` or `OrderedCollection` and **MAY** be privilege-filtered.
* Non-normative note: "`Announce` … is effectively what is known as 'sharing', 'reposting', or 'boosting'".
* ⇒ All relay `Announce`-wrapping semantics come from FEP-ae0c, not from ActivityPub.

### 5.8 Follow / Accept / Reject / Undo (§6.5, §7.5–§7.7, §6.10, §7.12)

* §6.5 (C2S): `Follow` is "used to subscribe to the activities of another actor"; the outbox side effect is that the server **SHOULD** add `object` to `actor`'s `following` **when and only if** an `Accept` with this `Follow` as object is subsequently received.
* §7.5 **[STD]**: "The side effect of receiving this in an **inbox** is that the server **SHOULD** generate either an `Accept` or `Reject` activity **with the Follow as the `object`** and deliver it to the `actor` of the Follow. The `Accept` or `Reject` **MAY** be generated automatically, or **MAY** be the result of user input (possibly after some delay in which the user reviews). Servers **MAY** choose to not explicitly send a `Reject`… though implementors ought to be aware that the server sending the request could be left in an intermediate state."
  * On receiving an `Accept` referencing our `Follow`: **SHOULD** add `actor` to the object actor's Followers Collection. On `Reject`: **MUST NOT**.
  * Non-normative note on unreachable followers: "if attempting to deliver to an actor for perhaps six months while the follower remains unreachable, it is reasonable that the delivering server remove the subscriber from the `followers` list. Timeframes and behavior for dealing with unreachable actors are left to the discretion of the delivering server."
* §7.6 **[STD]**: if the `object` of a received `Accept` is a `Follow` previously sent by the receiver, the server **SHOULD** add `actor` to the receiver's Following Collection.
* §7.7 **[STD]**: for `Reject`, the server **MUST NOT** add `actor` to the receiver's Following Collection.
* §6.10 **[STD]**: "**The undo activity and the activity being undone MUST both have the same actor.**" Exceptions: `Create`-based activities should use `Delete`, and `Add` should use `Remove`.
* §6.1 **[STD]**: clients submitting `Create`, `Update`, `Delete`, `Follow`, `Add`, `Remove`, `Like`, `Block`, `Undo` to an outbox **MUST** provide `object`; `Add`/`Remove` **MUST** also provide `target`.
* FEP-ae0c adds the relay-specific reading: for the Mastodon family the `Follow`'s `object` is the **Public pseudo-collection**, not an actor — "a deployed protocol behavior even though ActivityPub generally defines a `Follow` object as an actor" (Activity-Relay's own words).

### 5.9 Delete / Tombstone (§6.4, §7.4)

* §7.4 **[STD]**: "the server receiving the delete activity **SHOULD** remove its representation of the `object` with the same `id`, and **MAY** replace that representation with a `Tombstone` object." Plus the honest caveat: "(Note that after an activity has been transmitted from an origin server to a remote server, there is nothing in the ActivityPub protocol that can *enforce* remote deletion of an object's representation)."
* §6.4 **[STD]**: the server **MAY** replace the `object` with a `Tombstone`; "**If the deleted object is requested the server SHOULD respond with either the HTTP 410 Gone status code if a `Tombstone` object is presented as the response body, otherwise respond with a HTTP 404 Not Found.**"
* Tombstone shape (ActivityPub Example 17, verbatim):

```json
{
  "@context": "https://www.w3.org/ns/activitystreams",
  "id": "https://example.com/~alice/note/72",
  "type": "Tombstone",
  "published": "2015-02-10T15:04:55Z",
  "updated": "2015-02-10T15:04:55Z",
  "deleted": "2015-02-10T15:04:55Z"
}
```

* `Move` is **not defined at all** in ActivityPub. It comes from the ActivityStreams vocabulary and is specified for the fediverse by **FEP-7628 (`FINAL`)** — see §6.6.

### 5.10 Security considerations (§B, non-normative but the only spec text on these topics)

| § | Text (condensed, keywords preserved) |
|---|---|
| B.1 | "at the time of standardization, there are no strongly agreed upon mechanisms for authentication"; points at the SocialCG Authentication & Authorization best-practices report |
| B.2 | "Servers should not trust client submitted content, and federated servers also should not trust content received from a server other than the content's origin **without some form of verification**" |
| B.3 | **Accessing localhost URIs**: "permitting requests to localhost in a production client or server instance can be dangerous… consider making it a configuration option which **defaults to off**" |
| B.4 | **URI Schemes**: libraries "may try to be smart and reference schemes which may be undesirable, such as `file`. Client and server authors should carefully check how their libraries handle requests, and potentially **whitelist only certain safe URI types, such as `http` and `https`**" |
| B.5 | **Recursive Objects**: "Servers should set a limit on how deep to recurse while resolving objects… Failure to properly do so may result in denial-of-service security vulnerabilities" |
| B.6 | **Spam**: "it is recommended that servers filter incoming content both by local untrusted users and any remote users through some sort of spam filter" |
| B.7 | **Federation denial-of-service**: "Servers should implement protections against denial-of-service attacks from other, federated servers… for example, some kind of ratelimiting mechanism. Servers should be especially careful to implement this protection around **activities that involve side effects**. Servers **SHOULD** also take care not to overload servers with submissions, for example by using an **exponential backoff** strategy" |
| B.8 | **Client-to-server ratelimiting**: prevents DoS *and* "ensures that the server will not distribute so many activities that it triggers another server's denial-of-service protections" |
| B.9 | **Response DoS**: "servers should take care to **limit the size of Collection pages** they return to clients. Clients should still be prepared to limit the size of responses they are willing to handle in case they connect to malicious or compromised servers, for example by **timing out and generating an error**" |
| B.10 | **Sanitizing Content**: any field rendered for browsers "should take care to sanitize fields containing markup to prevent cross site scripting attacks" |
| B.11 | **bto/bcc**: already must be removed for delivery; "servers should omit these properties during display as well" |

---

## 6. Relevant FEPs

Canonical index: https://codeberg.org/fediverse/fep · rendered: https://fediverse.codeberg.page/fep/ · raw markdown pattern: `https://codeberg.org/fediverse/fep/raw/branch/main/fep/<id>/fep-<id>.md` · stable IRIs: `https://w3id.org/fep/<id>`.
FEP ids are the first 4 hex chars of `sha256(title)`.

**Enumerated FINAL FEPs** (complete, from the rendered index): `0151` NodeInfo in Fediverse Software (2025 edition) · `1b12` Group federation · `400e` Publicly-appendable ActivityPub collections · `521a` Representing actor's public keys · `67ff` FEDERATION.md · `7628` Move actor · `8fcf` Followers collection synchronization across servers · `a4ed` The FEP Process · `ae0c` Fediverse Relay Protocols: Mastodon and LitePub · `d556` Server-Level Actor Discovery Using WebFinger · `e232` Object Links · `f1d5` NodeInfo in Fediverse Software (2020, superseded by 0151).

### 6.1 FEP-ae0c: Fediverse Relay Protocols: Mastodon and LitePub — **`FINAL`** ← the relay FEP

Metadata: author Steve Bate; received 2024-10-19; **final 2025-03-14**; tracking issue #424.
Sources: https://codeberg.org/fediverse/fep/src/branch/main/fep/ae0c/fep-ae0c.md · https://fediverse.codeberg.page/fep/fep/ae0c · https://w3id.org/fep/ae0c

**Self-limiting statement (quote it in any audit):** "This is an informational FEP documenting the current status quo. It uses RFC-2119 requirements keywords only as a convenience. Also, **these are not standardized protocols. They will generally not be conformant with the ActivityPub standard** although they use some concepts from it."

Terminology defined: *relay client actor* / *relay client server* / *relay subscription* (established with a `Follow`) / *relay server actor* (= *relay actor*) / *relay server*; **HTTP Signature** = "(Cavage) used to verify message sender and contents"; **LD Signature** = "JSON-LD signature used to verify messages regardless of transport". Note the FEP's definition of "HTTP Signature" is explicitly **cavage-only** — FEP-ae0c predates Mastodon's RFC 9421 support and says nothing about RFC 9421.

**Mastodon relay protocol — client side:**

* Subscription: "Mastodon will POST an ActivityPub `Follow` request to the relay ActivityPub `inbox` URI. **The `object` of the `Follow` request MUST be the fully expanded URI of the Public pseudo-collection (`https://www.w3.org/ns/activitystreams#Public`).** The relay then responds to the `Follow` request with an `Accept` or `Reject` activity. The response time for the acknowledgement can be arbitrarily long since the subscription **MAY** require manual approval."
* "The request **MUST** be signed using the same HTTP Signature (Cavage) algorithms that Mastodon uses for ActivityPub federation. The relay will fetch the relay client actor document to obtain the actor's public key. For best interoperability, the actor ActivityPub document **SHOULD** be Mastodon-compatible. For example, `preferredUsername` **SHOULD** be provided in addition to all actor fields required by ActivityPub and the actor **SHOULD** provide a `sharedInbox` endpoint URL."
* "The relay client actor type **SHOULD** accurately reflect the actor type. However… some relay server implementations constrain the ActivityPub type of a client actor. For example, the relay server implementation might require the client actor to be an `Application` type and reject other types."
* Unsubscription: `Undo` with the original `Follow` (embedded or by URI) as `object`; "There is typically no response to the `Undo`."
* Publishing: "the publisher **MUST** sign the message using the Mastodon-specific LD Signature algorithm… The posted activity **MUST** be signed with a Mastodon-compatible HTTP Signature." Rationale for LD Signatures: receivers can verify without refetching, lowering load on the origin. Caveat quoted: "the LD Signatures are not easy to implement and Mastodon uses an outdated nonstandard form of the algorithm. The Mastodon documentation recommends not supporting LD Signatures."
* "Mastodon will relay the following activity types: `Create`, `Update`, `Delete`, `Move`. A relay actor **MAY** only forward those types although Mastodon will *accept* other relayed activities, such as `Announce`, without an LD Signature. In the `Announce` case, it will fetch the announced `object`."
* Receiving: "Relayed messages are posted to the relay client actor's `inbox`. **Relayed messages MUST have an HTTP Signature signed by the Relay Actor.**" If both HTTP and LD signatures are present, "the activity `actor` becomes the effective sender after LD Signature verification." If there is **no** LD signature and the message is an `Announce`, "then a relay client **MUST** ensure the content is legitimate (not spoofed). This may be done by fetching the announced activity from the originating server or using remote content from a local cache."

**Mastodon relay protocol — server side (i.e. what a relay MUST/SHOULD do):**

* `Follow`: "Ensure that `https://www.w3.org/ns/activitystreams#Public` is in the `object` property. Use the `actor` as the relay client actor URI and save the information about the subscriber. The relay server **MAY** decide to deny access based on factors like the signer's domain."
* `Undo/Follow`: "Verify that the `actor` is a known relay client and, if so, remove the client actor from the set of relay actor followers."
* Activity relaying: "the relay **MUST** verify the HTTP Signature of the activity and identify the originating actor. If the message is valid, it is then posted (**with the relay actor's HTTP Signature**) to the inboxes of the relay's followers. **No delivery is performed based on the ActivityPub audience targeting properties.** The relay **MUST not** send the relayed message to the originating relay client actor."
* "Typically a message is forwarded unchanged. However, a relay **MAY** do other processing on the message, such as wrapping a message without an LD Signature using an ActivityPub `Announce` activity before forwarding it (See pub-relay). Extended behaviors like this are not described in this FEP."
* "A relay actor **SHOULD** only relay messages from followers. A relay actor **SHOULD** only relay activities that it hasn't already relayed. **Addressing properties, like `to`, MUST be in a list even for a single URI.**"

Example payloads (verbatim from the FEP):

```json
{
    "@context": "https://www.w3.org/ns/activitystreams",
    "id": "https://client.example/6ae15297",
    "type": "Follow",
    "actor": "https://client.example/actor",
    "object": "https://www.w3.org/ns/activitystreams#Public"
}
```

```json
{
    "@context": "https://www.w3.org/ns/activitystreams",
    "id": "https://relay.example/15c0b99f-23d4-4488-ba9d-d0c7bc2876a5",
    "type": "Accept",
    "actor": "https://relay.example/actor",
    "object": {
        "@context": "https://www.w3.org/ns/activitystreams",
        "id": "https://client.example/6ae15297",
        "type": "Follow",
        "actor": "https://client.example/actor",
        "object": "https://www.w3.org/ns/activitystreams#Public"
    }
}
```

"The `Accept` activity **MAY** respond with the accepted `Follow` activity URI as the `object` or it may embed a copy of the original `Follow` activity. A `Reject` activity will have a similar structure."

```json
{
    "@context": "https://www.w3.org/ns/activitystreams",
    "id": "https://client.example/3f5ebd6d",
    "type": "Undo",
    "actor": "https://client.example/actor",
    "published": "2024-10-14T14:42:17.650139+00:00",
    "object": "https://client.example/6ae15297"
}
```

**Mastodon LD Signatures (FEP-ae0c's more accurate description):** "the Mastodon documentation for their LD Signatures is incomplete and inaccurate." Signing algorithm: (1) signature document with only `creator` + `created`, `@context` = `https://w3id.org/identity/v1` ("this context doesn't appear to be accessible on the web any more"); (2) URDNA2015-canonicalise → RDF → SHA-256 hexdigest; (3) same for the activity **without** the signature document; (4) **concatenate the two hex digests** and sign that with SHA-256/RSA; (5) Base64 → `signatureValue`; (6) `type` = `RsaSignature2017`; (7) attach as `signature`. Verification mirrors it, dropping `type`, `id`, `signatureValue` from the options hash.

**LitePub relay protocol:**

* "A LitePub relay client actor **MUST** have a type of `Application` and an actor ID ending with `/relay`." For best interop it should be Mastodon-actor-document-compatible and have WebFinger support. "(other implementations may use different actor ID structures (e.g., AodeRelay apparently uses `/actor` and works with Pleroma). General relay interoperability of these LitePub variants is not known.)"
* Subscription: `Follow` whose `object` is the **relay server actor URI**. "The relay server **MUST** respond to the `Follow` request with an `Accept` or `Reject`. **If accepted, the relay server sends a reciprocal `Follow` request for the LitePub client actor.** The client server **SHOULD** respond with `Accept` or `Reject` activity. A relay server **MAY** decide to ignore the subscription if no acknowledgement is received within a reasonable time interval."
* Publishing: "A LitePub relay client actor will send an `Announce` for a relayed object (like a `Note`). For best interoperability `Announce` **should** refer to the announced object using an URI (instead of embedding the object). **The `Announce` activity MUST be addressed to the relay server actor's followers collection.** (TODO it's not known if the admin addressing is also required). The `published` property **should** be included since some relay servers will reject activities without it."
* Receiving: "Messages received from a relay are typically wrapped in an `Announce` activity. After the `object` of the announce is fetched and validated, it is displayed on the federated timeline. It appears that Pleroma will accept a relayed `Create` activity (for Mastodon compatibility), but it will refetch the `Create` `object` since the LD Signature isn't processed."
* Documented LitePub quirks: the example `@context` includes `https://pleroma.example/schemas/litepub-0.1.jsonld` and `{"@language":"und"}`; "The JSON-LD context is not valid for JSON-LD processing. The litepub-0.1.jsonld document contains an invalid WebFinger-related context URL." and "The `state` property is not defined in the JSON-LD context."

**Other relay server considerations:**

* WebFinger: "**A relay server MUST implement WebFinger support for relay actors.** This is necessary because of Mastodon's actor fetching implementation. It's possible that it's not required for LitePub-only relay servers."
* NodeInfo: "A relay server **MAY** implement NodeInfo to advertise server activity and metadata."
* "A relay server **MAY** support multiple relay protocols. However, **there is no standard way to advertise those capabilities**." (⇒ FEP-844e is the proposed answer; see §6.5.)
* "A relay server often hosts a single actor, but any number of relay actors may be hosted… A relay client can subscribe to any number of relay actors in a given server." Dynamic relay-actor creation (per-hashtag/topic inboxes) is noted as risky "when used by misbehaving clients."

### 6.2 FEP-8b32: Object Integrity Proofs — **`DRAFT`** (type: implementation)

Author silverpill; received 2022-11-12; issue #29. **Not FINAL.**
Sources: https://codeberg.org/fediverse/fep/src/branch/main/fep/8b32/fep-8b32.md · https://fediverse.codeberg.page/fep/fep/8b32

* Motivation: "HTTP signatures… ties authentication to activity delivery, and limits the flexibility of the protocol. Integrity proofs… decouple authentication from the transport, and enable various protocol improvements such as offline verification and client-side signing."
* Based on W3C **Verifiable Credential Data Integrity 1.0** (https://www.w3.org/TR/vc-data-integrity/).
* Generation **MUST** follow VC-DI §4.2 *Add Proof*. `type` **MUST** be `DataIntegrityProof`; `proofPurpose` **MUST** be `assertionMethod`.
* `verificationMethod` may be an HTTP(S) URI or a DID URL. The controlled identifier document **MUST** be an actor object or a DID provably associated with an AP actor (via FEP-c390 or FEP-ef61). The verification method **MUST** be associated with the actor's `assertionMethod` property; implementers **SHOULD** use `assertionMethod` per **FEP-521a**.
* "Objects identified using fragment identifiers **SHOULD NOT** contain integrity proofs." "Objects **SHOULD NOT** contain more than one integrity proof."
* Verification **MUST** follow VC-DI §4.4 *Verify Proof*: remove `proof`, retrieve the verification method per Controlled Identifiers §3.3, canonicalise, hash, verify. The subject of the CID document **MUST** be the **owner** of the signed object (per FEP-fe34) or a provably associated DID.
* "If a verifier encounters an integrity proof that uses a verification method that it can't resolve, or uses a cryptosuite that is not supported, or the proof has expired (as indicated by the `expires` property), the verifier **SHOULD ignore the proof and try other authentication methods**."
* **"When verifying a delivered activity, the top-level integrity proof MUST take precedence over the HTTP signature if both are present. The HTTP signature MAY be dismissed."** ← direct conflict-of-precedence rule that a relay auditor must consider if the relay ever verifies proofs.
* Recommended cryptosuite **`eddsa-jcs-2022`**: canonicalisation = **JCS (RFC 8785)**, hashing = SHA-256, signatures = EdDSA.
* Backward compatibility: proofs (`proof`) and LD signatures (`signature`) can coexist. "If compatibility with legacy systems is desired, the integrity proof **MUST** be created and inserted **before** the generation of the linked data signature." "If both `proof` and `signature` are present in a received object, the linked data signature **MUST** be removed before the verification of the integrity proof."
* Privacy: "Integrity proofs can be repudiated by rotating the verification method."
* Example proof object (verbatim):

```json
"proof": {
  "@context": ["https://www.w3.org/ns/activitystreams", "https://w3id.org/security/data-integrity/v2"],
  "type": "DataIntegrityProof",
  "cryptosuite": "eddsa-jcs-2022",
  "verificationMethod": "https://server.example/users/alice#ed25519-key",
  "proofPurpose": "assertionMethod",
  "proofValue": "...",
  "created": "2023-02-24T23:36:38Z"
}
```

* Implementations listed: Mitra, Vervis, Streams, Hubzilla, Fedify, apsig, tootik, Gush!, squidcity, **Mastodon (verification, PR #39530)**.
* Mastodon's implementation **[IMPL]** (`app/lib/activitypub/object_integrity_proof.rb`, main): `SUPPORTED_CRYPTOSUITES = %w(eddsa-jcs-2022 mldsa44-jcs-2024)`; requires `proof.type == 'DataIntegrityProof'`, `verificationMethod` present, `proofPurpose == 'assertionMethod'`, `proofValue` present; honours `proof.expires`; requires the keypair type to match the cryptosuite (`ed25519` / `ml-dsa-44`); `to_be_verified = SHA256(proofConfig JCS) ‖ SHA256(unsecuredDocument JCS)`. Mastodon's docs add: "Mastodon currently **prefers Linked Data Signatures** and will only attempt to verify an Object Integrity Proof if the Linked Data Signature is absent or unverifiable" — i.e. the *opposite* precedence to FEP-8b32's MUST. Flag this as a live ecosystem inconsistency.

### 6.3 FEP-521a: Representing actor's public keys — **`FINAL`**

Author silverpill; received 2023-07-08; **final 2025-06-14**; issue #130.
Sources: https://codeberg.org/fediverse/fep/src/branch/main/fep/521a/fep-521a.md · https://fediverse.codeberg.page/fep/fep/521a

* Rationale: `publicKey` is "considered deprecated and is not present in the latest version of Security Vocabulary".
* Each public key **MUST** be a `Multikey` object per Controlled Identifiers §2.2.2, with: `id` (unique global identifier); `type` **MUST** be `"Multikey"`; `controller` **MUST** match the actor ID; `publicKeyMultibase` = Multibase(Multicodec prefix ‖ key), and "Implementations **MUST** use the `base-58-btc` alphabet".
* Key IDs **MUST** be absolute URIs; **SHOULD** be generated by appending a fragment to the actor ID (single fetch for actor+keys); each key **MUST** have a unique fragment. Resolution per CID §3.4.
* Signing keys **MUST** be added to the actor's `assertionMethod` array. "Implementations are discouraged from adding any objects to the `assertionMethod` array that do not conform to this specification. Implementations encountering non-conformant entries **SHOULD** ignore them."
* "An actor **MAY** have no associated public keys."
* Security: "Each actor is expected to have a different secret key." Secret keys must be stored in binary form, or decoded with a constant-time algorithm, to prevent side-channel attacks. **Warning:** CID requires base-58-btc for multibase-encoded *secret* keys, and "available implementations of Base58 decode algorithm may not be constant-time".
* Example (verbatim):

```json
{
    "@context": ["https://www.w3.org/ns/activitystreams", "https://www.w3.org/ns/cid/v1"],
    "type": "Person",
    "id": "https://server.example/users/alice",
    "inbox": "https://server.example/users/alice/inbox",
    "outbox": "https://server.example/users/alice/outbox",
    "assertionMethod": [
        {
            "id": "https://server.example/users/alice#ed25519-key",
            "type": "Multikey",
            "controller": "https://server.example/users/alice",
            "publicKeyMultibase": "z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2"
        }
    ]
}
```

* Mastodon ≥4.7 **accepts** `Multikey`/`assertionMethod` keys but **does not publish** them (`FEDERATION.md`). The CG report adds that FEP-521a "is not yet widely supported in the fediverse".

### 6.4 FEP-67ff: FEDERATION.md — **`FINAL`** (this is *not* the HTTP-signature FEP)

Author silverpill; received 2023-09-05; **final 2024-09-22**; issue #157.
Sources: https://codeberg.org/fediverse/fep/src/branch/main/fep/67ff/fep-67ff.md · https://fediverse.codeberg.page/fep/fep/67ff

* "`FEDERATION.md` is a file containing information necessary for achieving interoperability with a federated service."
* Requirements: it **MUST** be a valid Markdown document; **MUST** be located in the root of a project's code repository (may link elsewhere if docs live elsewhere); **SHOULD** include a list of implemented federation protocols; **SHOULD** include a list of supported FEPs. Structure/content otherwise arbitrary.
* Non-normative template lists ActivityPub (S2S), WebFinger, Http Signatures (draft-cavage), NodeInfo under protocols, and FEP-67ff under FEPs.
* ~40 implementations listed including Mastodon, Akkoma, Friendica, Iceshrimp.NET, snac, BookWyrm, WordPress, Mitra, Streams, PieFed, NeoDB, tootik.
* **Audit relevance:** a relay repo without a root `FEDERATION.md` is non-conformant with a `FINAL` FEP. Mastodon's own `FEDERATION.md` is the model for how to declare HTTP-signature and FEP support with per-version tables.

### 6.5 FEP-844e: Capability discovery — **`DRAFT`**

Author silverpill; received 2025-06-14; issue #624. Based on FEP-aaa3.
Source: https://fediverse.codeberg.page/fep/fep/844e

* An application advertises capabilities via `implements` on an `Application` object (which "might not be an actor"). `implements` **MUST** be an array of objects with `href` (**REQUIRED**, must be a URI) and `name` (**RECOMMENDED**, short description). Order is not important.
* Link to an actor with `generator`; the value **SHOULD** be a partial object containing `implements`; it **MAY** be anonymous.
* Discovery of the `Application` object via WebFinger is described by **FEP-d556**. "**Capability discovery through NodeInfo endpoint is discouraged.**"
* "Implementers **MUST NOT** use it in cases where capabilities can be inferred from properties and types of objects."
* Non-normative capability registry — directly relevant to RFC 9421 advertising:

| Name | Identifier |
|---|---|
| RFC-9421: HTTP Message Signatures | `https://datatracker.ietf.org/doc/html/rfc9421` |
| RFC-9421 signatures using the Ed25519 algorithm | `https://datatracker.ietf.org/doc/html/rfc9421#name-eddsa-using-curve-edwards25` |
| RFC-9421 signatures using the ml-dsa-44 algorithm | `https://c2sp.org/httpsig-pq@v1.0.0#ml-dsa-44` |

* Example (verbatim):

```json
{
  "@context": ["https://www.w3.org/ns/activitystreams", "https://w3id.org/fep/844e"],
  "id": "https://social.example/actors/1",
  "type": "Person",
  "inbox": "https://social.example/actors/1/inbox",
  "outbox": "https://social.example/actors/1/outbox",
  "generator": {
    "type": "Application",
    "implements": [
      { "href": "https://datatracker.ietf.org/doc/html/rfc9421", "name": "RFC-9421: HTTP Message Signatures" }
    ]
  }
}
```

* Implementations: Streams, Forte, Mitra, ActivityPub for WordPress, tootik. Note (from a Fedify/Bonfire interop thread) that **Fedify does not implement FEP-844e**, so peers fall back to draft-cavage when sending to it. This is the mechanism that would let a relay advertise RFC 9421 support instead of relying on probe-and-fallback.

### 6.6 FEP-7628: Move actor — **`FINAL`**

Author silverpill; received 2023-09-20; **finalised 2026-08-26**; issue #168.
Source: https://codeberg.org/fediverse/fep/raw/branch/main/fep/7628/fep-7628.md

* Actors are **linked** via `alsoKnownAs` (most popular; used by Mastodon), FEP-c390 identity proofs (same `subject`), or verified `rel-me` links.
* Among linked actors there **MUST** be one **primary** actor; migration = change of primary.
* `Move` **MUST** have: `id`, `type: Move`, `actor` (the actor performing the migration), `object` (the **old** primary actor ID), `target` (the **new** primary actor ID). "The activity is considered valid if `object` and `target` actors are linked."
* "Upon receiving valid `Move` activity, all actors following `object` **MAY** un-follow it by sending `Undo(Follow)` activity and **MUST** either send `Follow` activity to the `target` or otherwise notify the user that their contact has moved."
* Two sub-types: **push mode** (sent by the old actor; old server must be online; activity **MUST** be addressed to the followers of the *old* actor) and **pull mode** (sent by the new actor; old server may be offline; the mover needs a reserve copy of the follower list; activity **MUST** be addressed to the followers of the *new* actor).
* `movedTo` (`https://w3id.org/fep/7628#movedTo`): if the old primary actor was deactivated, it **MUST** have `movedTo`. "**Publishers SHOULD NOT deliver activities to actor's inbox if `movedTo` property is present.**" If not deactivated, `copiedTo` (`https://w3id.org/fep/7628#copiedTo`) **MUST** be used instead. After adding either, the actor **SHOULD** notify followers with an `Update`.
* Example (push mode, verbatim):

```json
{
  "@context": "https://www.w3.org/ns/activitystreams",
  "id": "https://server1.example/activities/9b496346-fa69-40ac-bc4e-7ac06192abe1",
  "type": "Move",
  "actor": "https://server1.example/users/alice",
  "object": "https://server1.example/users/alice",
  "target": "https://server2.example/users/alice",
  "to": "https://www.w3.org/ns/activitystreams#Public",
  "cc": "https://server1.example/users/alice/followers"
}
```

* **Relay relevance:** FEP-ae0c lists `Move` among the four types Mastodon relays. A relay fanning out `Move` **MUST** preserve `object`/`target` exactly, because receivers validate the link via `alsoKnownAs` (Mastodon: `target_account.also_known_as.include?(origin_account.uri)` — a relay that rewrites or drops `alsoKnownAs`-relevant state, or re-authors the activity, breaks migration).
* Related: FEP-1580 (`DRAFT`, migration Collection), FEP-ef61 (`DRAFT`, Portable Objects).

### 6.7 FEP-d556: Server-Level Actor Discovery Using WebFinger — **`FINAL`**

Author Steve Bate; received 2024-01-20; **final 2025-03-15**; issue #243.
Source: https://fediverse.codeberg.page/fep/fep/d556

* "To discover a server-level actor's URI, query WebFinger with the **server prefix** as the resource query parameter": `GET /.well-known/webfinger?resource=https://server.example/`
* The actor URI is the `href` of a link with `rel` = **`https://www.w3.org/ns/activitystreams#Service`**. "The type of the Server-level Actor itself is not required to be the same as the relation type." That `rel` "**may be replaced with `self`** if there is no ambiguity between the server-level actor and user's actor in a single actor server."
* `subject` "would typically be the resource URI. This proposal does not depend on any specific URI for `subject`, although the ActivityPub actor URI is recommended."
* `http://webfinger.net/rel/profile-page` may link to server metadata; structure undefined.
* Multiple server-level actors may be disambiguated with standard WebFinger `properties` (e.g. `http://schema.org/roleName`).
* Filtering: `GET /.well-known/webfinger?resource=https://server.example/&rel=self`.
* Use cases enumerated include **"Relay Support: A server-level actor can be used for subscribing to a relay (often using an ActivityPub `Follow` request) and receiving `inbox` messages"** and signing fetch requests to break authorized-fetch loops.
* Explicit caveat: "**The standard role and responsibilities of server-level actors are not defined here (or elsewhere, at the time of this submission).** Several implementations have something they call an Instance Actor or Application Actor, but they may or may not be interoperable since no standard behaviors have been defined at this time."
* Mastodon's divergence documented in the FEP: it does **not** support `rel` filtering, and its `subject` is the account URI (`acct:mastodon.social@mastodon.social`) rather than the recommended actor URI. Mastodon example response (verbatim from the FEP):

```json
{
  "subject": "acct:mastodon.social@mastodon.social",
  "aliases": ["https://mastodon.social/actor"],
  "links": [
    { "rel": "http://webfinger.net/rel/profile-page", "type": "text/html", "href": "https://mastodon.social/about/more?instance_actor=true" },
    { "rel": "self", "type": "application/activity+json", "href": "https://mastodon.social/actor" },
    { "rel": "http://ostatus.org/schema/1.0/subscribe", "template": "https://mastodon.social/authorize_interaction?uri={uri}" }
  ]
}
```

* Preferred over FEP-2677 (NodeInfo-based), for reasons the FEP spells out: WebFinger is required for federation with most AP implementations whereas NodeInfo is not; WebFinger is IETF-standardised, NodeInfo "defined informally"; FEP-2677 adds a non-standard `rel` to the NodeInfo index which "may have surprising effects on some consuming implementations"; `as:Service` is the W3C-primer-suggested type for this resource; FEP-2677 requires `as:Application` and only a singleton.
* Implementations: FIRM, Mastodon ("something similar"), Streams, Mitra, squidcity, ActivityPub for WordPress, tootik.

### 6.8 FEP-2c59: Webfinger address discovery from an actor — **`DRAFT`**

Author Evan Prodromou; received 2024-01-04; issue #226. Source: https://fediverse.codeberg.page/fep/fep/2c59

* An actor **SHOULD** include a `webfinger` property = its canonical Webfinger address. The property is **functional** (at most one per actor).
* "If provided, the JRD link data for the Webfinger address in the `webfinger` property **MUST** link directly to the actor URL verbatim, **without redirects or aliases**."
* The identity **SHOULD** be a plain address (`user@domain.example`) and **MAY** be an `acct:` URL.
* Context document: `https://purl.archive.org/socialweb/webfinger`, mapping `webfinger` → `https://purl.archive.org/socialweb/webfinger#webfinger` with `@type` `xsd:string`.
* Security: "The property should only be treated as the preferred Webfinger address for the actor if it comes from the actor `id` URL, or if it is delivered with the actor's HTTP Signature via the ActivityPub protocol."
* **Mastodon ≥ 4.6.0** supports it and it "takes priority over the flow described above [preferredUsername + domain], and `preferredUsername` is only used if the `webfinger` attribute is missing or malformed."
* Mastodon's actor serializer (main) does emit `webfinger` = `object.local_username_and_domain`.

### 6.9 FEP-0151 / FEP-f1d5: NodeInfo — **`FINAL`** (both)

* **FEP-f1d5** (2020) and **FEP-0151** (received 2025-05-12, **final 2026-03-07**, issue #599) — the 2025 edition supersedes f1d5.
* Source: https://fediverse.codeberg.page/fep/fep/0151
* "Servers **SHOULD** implement NodeInfo protocol version **2.1**."
* Privacy: "The NodeInfo endpoint could be disabled to hide that information."
* Hiding stats: "While the NodeInfo 2.1 schema specifies `usage` and `usage.users` as required properties, it does not require any additional properties within `usage.users`. Servers **MUST NOT** publish intentionally skewed usage statistics; instead, servers wishing to hide their usage statistics **SHOULD** publish an empty object: `{"usage": {"users": {}}}`."
* Capability detection: "Servers **SHOULD NOT** rely on NodeInfo data for protocol negotiation and capability detection, because server operators might intentionally disable NodeInfo. Servers **MUST NOT** infer capabilities from the `software` field and **MUST** treat `software.name` and `software.version` values as **opaque strings**… However, software version information **MAY** be used to block instances with known security vulnerabilities. Instead of NodeInfo, protocol-specific capability discovery mechanisms could be used… **FEP-844e**."
* Widely used `metadata` keys (non-standardised): `nodeName` (string), `nodeDescription` (string), `staffAccounts` (array of actor IDs), `federation.enabled` (boolean). Example:

```json
{
  "metadata": {
    "nodeName": "My server",
    "nodeDescription": "My server",
    "staffAccounts": ["https://social.example/actors/1"],
    "federation": { "enabled": true }
  }
}
```

* Implementations of 0151: ActivityPub for WordPress, Mitra, squidcity, BadgeFed, Ktistec.
* **Mastodon implements FEP-f1d5 (not 0151) and publishes NodeInfo `2.0`** — `NodeInfo::Serializer#version == '2.0'`, discovery `rel: 'http://nodeinfo.diaspora.software/ns/schema/2.0'`.

### 6.10 FEP-e2ce — see §3.5 (**`DRAFT`, off-index, fork-only, partly TODO**)

### 6.11 Corrections to the premises in the request

| Premise | Finding |
|---|---|
| "FEP-67ff (HTTP signatures?)" | **No.** FEP-67ff is *FEDERATION.md*, `FINAL`. |
| "FEP-8b32" as RFC 9421-adjacent | **No.** FEP-8b32 is *Object Integrity Proofs* (embedded VC-DI proofs), `DRAFT`. It interacts with HTTP signatures only via its precedence rule (§6.2). |
| "FEP-f8ac or any FEP about relays/relay discovery" | **`FEP-f8ac` does not exist** — absent from both the FINAL and DRAFT id enumerations of the FEP repo. The relay FEP is **FEP-ae0c (`FINAL`)**; relay/server-actor *discovery* is **FEP-d556 (`FINAL`)**; capability advertisement is **FEP-844e (`DRAFT`)**. |
| "the fediverse 'Enhancement Proposals' status of RFC 9421 adoption" | **There is no FEP for RFC 9421 adoption.** The closest artefacts are: the W3C SocialCG **CG Report** (non-normative, and it still documents cavage-12 as the profile), **FEP-844e** (how to *advertise* RFC 9421 support, `DRAFT`), **FEP-e2ce** (draft, fork-only, cavage-focused), and Mastodon's `FEDERATION.md` version table (implementation-declared). |

---

## 7. WebFinger (RFC 7033) and NodeInfo 2.1

### 7.1 WebFinger protocol requirements **[STD]**

Source: https://www.rfc-editor.org/rfc/rfc7033.html (September 2013, Standards Track).

| § | Requirement |
|---|---|
| 4 | "A WebFinger request is an **HTTPS** request to a WebFinger resource." "WebFinger resources **MUST NOT** be served with any other URI scheme (such as HTTP)." |
| 4 | "The path component of a WebFinger URI **MUST** be the well-known path **`/.well-known/webfinger`**." "A WebFinger URI **MUST** contain a query component…" |
| 4 | Host significance: "If the query target contains a 'host' portion… then the host to which the WebFinger query is issued **SHOULD** be the same as the 'host' portion of the query target, unless the client receives instructions through some out-of-band mechanism." |
| 4.1 | The query **MUST** contain a `resource` parameter and **MAY** contain one or more `rel` parameters. Values are percent-encoded per RFC 3986 §2.1, with `=` and `&` inside values also percent-encoded. "The client **MUST NOT** insert any spaces while constructing the string." Parameter order is not significant. |
| 4.2 | `resource` **MUST** appear **exactly once**. Absent/malformed ⇒ bad request (RFC 2616 §10.4.1 ⇒ **400**). No information for the value ⇒ **404** (RFC 2616 §10.4.5). |
| 4.2 | "A client **MUST** query the WebFinger resource using **HTTPS only**. If the client determines that the resource has an invalid certificate, the resource returns a 4xx or 5xx status code, or if the HTTPS connection cannot be established for any reason, then the client **MUST** accept that the WebFinger query has failed and **MUST NOT** attempt to reissue the WebFinger request using HTTP over a non-secure connection." |
| 4.2 | "A WebFinger resource **MUST** return a JRD as the representation for the resource if the client requests no other supported format explicitly via the HTTP `Accept` header… The WebFinger resource **MUST silently ignore** any requested representations that it does not understand or support. The media type used for the JRD is **`application/jrd+json`**." |
| 4.2 | "A WebFinger resource **MAY** redirect the client; if it does, the redirection **MUST only be to an `https` URI** and the client **MUST** perform certificate validation again when redirected." |
| 4.2 | "A WebFinger resource **can** include cache validators in a response to enable conditional requests by the client and/or expiration times as per Section 13 of RFC 2616." |
| 4.3 | `rel` filters the returned links; all other JRD members remain present. May be repeated. "WebFinger resources **SHOULD** support the `rel` parameter. If the resource does not support the `rel` parameter, it **MUST ignore** the parameter and process the request as if no `rel` parameter values were present." No matches ⇒ `links` empty or absent. |
| 4.4 | JRD members: `subject` (string), `aliases` (array of strings), `properties` (object of URI→string-or-null), `links` (array of objects). "**When processing a JRD, the client MUST ignore any unknown member and not treat the presence of an unknown member as an error.**" |
| 4.4.1 | `subject` "SHOULD be present". It **MAY** differ from the requested `resource` (e.g. account moved, or canonical form). |
| 4.4.2 | `aliases` — zero or more URI strings identifying the same entity; **OPTIONAL**. |
| 4.4.3 | `properties` — names are URIs, values are strings or null; **OPTIONAL**. |
| 4.4.4 | `links` — **OPTIONAL**. Order **MAY** be interpreted as preference (first of duplicate `rel`s is preferred). Members: `rel`, `type`, `href`, `titles`, `properties`. |
| 4.4.4.1 | `rel` **MUST** be present, and **MUST** contain **exactly one** URI or registered relation type. URI rel values are compared with RFC 3986 §6.2.1 Simple String Comparison. |
| 4.4.4.2 | `type` — media type of the dereferenced target; **OPTIONAL**. |
| 4.4.4.3 | `href` — URI of the target; **OPTIONAL**. |
| 4.4.4.4 | `titles` — names are language tags or `"und"`; a JRD **SHOULD NOT** include more than one title per language tag; duplicates **MUST NOT** be treated as an error. |
| 4.4.4.5 | `properties` inside a link — **OPTIONAL**. |
| 4.5 | WebFinger is neutral on the resource scheme: `acct` (RFC 7565), `http`, `https`, `mailto`, or others. |
| 5 | **CORS**: "servers **MUST** include the `Access-Control-Allow-Origin` HTTP header in responses. Servers **SHOULD** support the least restrictive setting by allowing any domain access: `Access-Control-Allow-Origin: *`." Intranet/sensitive servers **SHOULD** use a more restrictive value. |
| 7 | Hosted WebFinger: the web server **MUST** return a redirect status with `Location` pointing at the hosted service URI (need not be the well-known path there). Example uses `307 Temporary Redirect`. |
| 8 | Any application using WebFinger **MUST** specify the URI scheme(s) and forms; **MUST** define host resolution where the scheme has no host; **MUST** define property URIs and values; **MUST** define each link's `rel`, expected `type`, properties and titles; simple-token rels **MUST** be IANA-registered (§10.3) and properties **MUST** be registered (§10.4). |
| 8.5 | "Any syntactically valid properties or links the client receives and that are not fully understood **SHOULD** be ignored and **SHOULD NOT** cause the client to report an error." |
| 9.1 | "The use of HTTPS is **REQUIRED**… clients **MUST NOT** issue queries over a non-secure connection. Clients **MUST** verify that the certificate used on an HTTPS connection is valid and accept a response only if the certificate is valid." |
| 9.2 | Systems exposing personal data via WebFinger **MUST** provide an interface for users to select which elements are exposed; "WebFinger **MUST NOT** be used to provide any personal data unless publishing that data… was explicitly authorized by the person". |
| 9.3 | "It is **RECOMMENDED** that implementers of WebFinger server software take steps to mitigate abuse, including malicious over-use of the server and harvesting of user information… **rate-limiting by IP address** will prevent or at least dramatically slow harvest…" Clients "strongly advised… not [to] perform WebFinger queries unless authorized by the user to do so." |
| 10.1 | Registers the `webfinger` well-known URI (RFC 5785). |
| 10.2 | Registers **`application/jrd+json`**. "because RFC 4627 already defines the character encoding for JSON, **no `charset` parameter is used**." |

### 7.2 Mastodon's WebFinger requirements (docs) **[IMPL]**

Source: https://docs.joinmastodon.org/spec/webfinger/

Flow for `username@domain` / `@username@domain`:

1. Construct an `acct:` URI; request WebFinger for that `resource`.
2. Check: **the `subject` is present**; **the `links` array contains a link with `rel` = `self` and `type` = either `application/ld+json; profile="https://www.w3.org/ns/activitystreams"` or `application/activity+json`**; the `href` for that link **resolves to an ActivityPub actor**.
3. From the actor, take `preferredUsername` + the actor server's hostname, build an `acct:` URI, and WebFinger that. If `subject` matches the `resource`, stop. Otherwise, if `subject` is a different canonical account URI, perform an additional WebFinger request for it and re-check that it links to the same actor.
4. **Since Mastodon 4.6.0**, **FEP-2c59** is supported: an explicit `webfinger` property on the actor "takes priority over the flow described above, and `preferredUsername` is only used if the `webfinger` attribute is missing or malformed."

"Because Mastodon heavily relies on mentions for addressing other profiles, **WebFinger is required for fully interoperating with Mastodon.** … Searching for any objects or profiles from an ActivityPub implementation without WebFinger will fail because the author cannot be converted to a user in the local database."

Minimal viable response (docs, verbatim):

```json
{
  "subject": "acct:username@host.example",
  "links": [
    { "href": "https://host.example/accounts/username", "rel": "self", "type": "application/activity+json" }
  ]
}
```

Full Mastodon response (docs, verbatim):

```json
{
  "subject": "acct:Gargron@mastodon.social",
  "aliases": ["https://mastodon.social/@Gargron", "https://mastodon.social/users/Gargron"],
  "links": [
    { "rel": "http://webfinger.net/rel/profile-page", "type": "text/html", "href": "https://mastodon.social/@Gargron" },
    { "rel": "self", "type": "application/activity+json", "href": "https://mastodon.social/users/Gargron" },
    { "rel": "http://ostatus.org/schema/1.0/subscribe", "template": "https://mastodon.social/authorize_interaction?uri={uri}" }
  ]
}
```

Mastodon's actual serializer (main) **[IMPL]** emits, in order: `http://webfinger.net/rel/profile-page` (text/html), `self` (`application/activity+json`), `http://ostatus.org/schema/1.0/subscribe` (template), `https://w3id.org/fep/3b86/Create` (template `…/share?text={content}`), `https://w3id.org/fep/3b86/Object` (template `…/authorize_interaction?uri={object}`), and conditionally `http://webfinger.net/rel/avatar`. `aliases` = `[short_account_url, ActivityPub::TagManager.uri_for(account)]`, or `[instance_actor_url]` for the instance actor. `subject` = `account.to_webfinger_s`. The avatar link is suppressed when `DISALLOW_UNAUTHENTICATED_API_ACCESS=true` or in limited-federation mode.

Mastodon's WebFinger controller (main) **[IMPL]**: `expires_in 3.days, public: true`; `content_type: 'application/jrd+json'`; `410 Gone` when the account is `permanently_unavailable?`; `400` on `ParameterMissing`/`InvalidRequest`; `404` on `RecordNotFound`; error responses use `expires_in 3.minutes, public: true`.

### 7.3 NodeInfo 2.1 — exact shapes **[PROTOCOL]**

Sources: http://nodeinfo.diaspora.software/protocol.html · schema http://nodeinfo.diaspora.software/ns/schema/2.1 · repo https://github.com/jhass/nodeinfo

**Discovery.** "Servers **must** provide the well-known path `/.well-known/nodeinfo` and provide a **JRD document** referencing the supported documents via Link elements." Known rels: `…/ns/schema/1.0`, `1.1`, `2.0`, `2.1`. Client behaviour: try HTTPS first and fall back to HTTP on connection/cert errors; follow HTTP redirects; abandon on 404/400 (may mark host as non-supporting); retry on 500; "follow the link matching the **highest schema version it supports**". Discovery for media types other than `application/json` is left unspecified.

```json
{
  "links": [
    { "rel": "http://nodeinfo.diaspora.software/ns/schema/2.1", "href": "https://example.org/nodeinfo/2.1" }
  ]
}
```

**Retrieval.** "a client **should** set the Accept header to the `application/json` media type. A server **must** provide the data at least in this media type. A server **should** set a Content-Type of **`application/json; profile="http://nodeinfo.diaspora.software/ns/schema/2.1#"`**, where the value of profile matches the resolution scope of the NodeInfo schema version that's being returned. A server **may** provide additional representations."

**Schema 2.1** (JSON Schema draft-04, `id: http://nodeinfo.diaspora.software/ns/schema/2.1#`, `additionalProperties: false`). Required top-level: `version`, `software`, `protocols`, `services`, `openRegistrations`, `usage`, `metadata`.

| Property | Constraints |
|---|---|
| `version` | `enum: ["2.1"]` |
| `software` | object, `additionalProperties: false`, required `name`, `version`. `name`: string matching **`^[a-z0-9-]+$`** ("The canonical name of this server software"). `version`: string. `repository`: string (URL of source repo) — *2.1 addition*. `homepage`: string — *2.1 addition* |
| `protocols` | array, `minItems: 1`, items `enum`: `activitypub`, `buddycloud`, `dfrn`, `diaspora`, `libertree`, `ostatus`, `pumpio`, `tent`, `xmpp`, `zot` |
| `services` | object, `additionalProperties: false`, required `inbound`, `outbound`. `inbound` items enum: `atom1.0`, `gnusocial`, `imap`, `pnut`, `pop3`, `pumpio`, `rss2.0`, `twitter`. `outbound` items enum: `atom1.0`, `blogger`, `buddycloud`, `diaspora`, `dreamwidth`, `drupal`, `facebook`, `friendica`, `gnusocial`, `google`, `insanejournal`, `libertree`, `linkedin`, `livejournal`, `mediagoblin`, `myspace`, `pinterest`, `pnut`, `posterous`, `pumpio`, `redmatrix`, `rss2.0`, `smtp`, `tent`, `tumblr`, `twitter`, `wordpress`, `xmpp`. Both `minItems: 0` |
| `openRegistrations` | boolean |
| `usage` | object, `additionalProperties: false`, required `users`. `users`: object, `additionalProperties: false`, optional `total`, `activeHalfyear` ("signed in at least once in the last 180 days"), `activeMonth` ("…last 30 days") — all integers `minimum: 0`. `localPosts`, `localComments`: integers `minimum: 0` |
| `metadata` | object, `minProperties: 0`, **`additionalProperties: true`** ("Free form key value pairs for software specific values. Clients should not rely on any specific key present.") |

Minimal valid NodeInfo 2.1 for a relay with hidden stats (combining the schema with FEP-0151's hiding guidance):

```json
{
  "version": "2.1",
  "software": { "name": "cf-activity-relay", "version": "1.0.0" },
  "protocols": ["activitypub"],
  "services": { "inbound": [], "outbound": [] },
  "openRegistrations": false,
  "usage": { "users": {} },
  "metadata": {}
}
```

⚠️ `additionalProperties: false` is set on the top level **and** on `software`, `services`, `usage`, and `usage.users`. Adding unregistered keys anywhere except `metadata` makes the document schema-invalid. (Note: `software.repository`/`software.homepage` are valid in 2.1 but **not** in 2.0.)

Mastodon's NodeInfo (main) **[IMPL]**: discovery `expires_in 3.days, public: true`; document `expires_in 30.minutes, public: true`; `version: '2.0'`; discovery link `rel: 'http://nodeinfo.diaspora.software/ns/schema/2.0'`; `software: {name: 'mastodon', version: Mastodon::Version.to_s}`; `protocols: %w(activitypub)`; `services: {outbound: [], inbound: []}`; `metadata: {nodeName, nodeDescription, optInServerDirectory, optInServerRecommendation}`.

---

## 8. HTTP-level practices for federation servers

### 8.1 Content types

| Direction | Media type | Requirement | Source |
|---|---|---|---|
| Client/server **must** accept on GET | `application/ld+json; profile="https://www.w3.org/ns/activitystreams"` | "Servers… **MUST** present the ActivityStreams object representation in response to" it; "The client **MUST** specify an `Accept` header with" it | ActivityPub §3.2 **[STD]** |
| Also **should** accept | `application/activity+json` | "and **SHOULD** also present the ActivityStreams representation in response to `application/activity+json` as well" | ActivityPub §3.2 **[STD]** |
| C2S POST to outbox | `application/ld+json; profile="…"` | clients **MUST** POST with that Content-Type; "Servers **MAY** interpret a Content-Type or Accept header of `application/activity+json` as equivalent to `application/ld+json; profile="…"` for client-to-server interactions" | ActivityPub §6 **[STD]** |
| IANA registration | `application/activity+json` | Registered **2018-03-06**; **no required and no optional parameters** (so there is no registered `profile` parameter for it); encoding "always represented in the utf-8 charset"; change controller W3C | https://www.iana.org/assignments/media-types/application/activity+json |
| WebFinger | `application/jrd+json` | **MUST** be returned when no other supported format is requested; **no `charset` parameter** | RFC 7033 §4.2, §10.2 **[STD]** |
| NodeInfo | `application/json` (min) / `application/json; profile="http://nodeinfo.diaspora.software/ns/schema/2.1#"` (should) | see §7.3 | NodeInfo protocol |

Mastodon's actual behaviour **[IMPL]**: `config/initializers/mime_types.rb` registers `application/json` as `:json` with synonyms `text/x-json`, `application/jsonrequest`, **`application/jrd+json`**, **`application/activity+json`**, **`application/ld+json`** — i.e. all are treated identically for routing, and the actor is *served* as `content_type: 'application/activity+json'`. Mastodon does **not** distinguish the `profile` parameter.

Practical rule for a relay: **serve `application/activity+json`, and accept `Accept` values containing either `application/activity+json` or `application/ld+json; profile="https://www.w3.org/ns/activitystreams"`.** Send `Content-Type: application/activity+json` on outbound deliveries (this is what Mastodon, Owncast and most implementations do; Mastodon's own docs example uses `application/ld+json; profile="…"` on inbound, showing both are in the wild).

### 8.2 Caching headers for actor documents

ActivityPub **[STD]** says only: "HTTP caching mechanisms [RFC7234] **SHOULD** be respected when appropriate, both in clients receiving responses from servers as well as servers sending responses to clients" (§6 and §7 preamble). There is no specified `max-age`.

Observed reference values (Mastodon main) **[IMPL]**:

| Resource | Header set |
|---|---|
| Actor JSON (`AccountsController#show`, `format.json`) | `expires_in 3.minutes, public: !(actors_require_signature? && signed_request_account.present?)`; `Vary: Accept, Accept-Language, Cookie` (+`, Signature` when `actors_require_signature?`); `render_with_cache` with `content_type: 'application/activity+json'` and a 3-minute Rails cache |
| Actor HTML | `expires_in(15.seconds, public: true, stale_while_revalidate: 30.seconds, stale_if_error: 1.hour)` when not signed in |
| Actor RSS | `expires_in 1.minute, public: true` |
| WebFinger | `expires_in 3.days, public: true` (errors: `3.minutes`) |
| NodeInfo discovery | `expires_in 3.days, public: true` |
| NodeInfo document | `expires_in 30.minutes, public: true` |

`CacheConcern#enforce_cache_control!` **[IMPL]** is the important pattern:

> "Prevents high-entropy headers such as `Cookie`, `Signature` or `Authorization` from being used as cache keys, while allowing to `Vary` on them (to not serve anonymous cached data to authenticated requests when authentication matters)." If `Vary` includes `cookie`/`authorization`/`signature` **and** the request carries that header, `response.cache_control` is replaced with **`private, no-store`**.

The CG report §3.4 **[CG]** states the same requirement normatively-ish: "include `Signature` in your `Vary` header for responses that depend on request signatures… This prevents valid responses from being cached and returned to other future requests with missing or invalid signatures," and notes the cost: "ActivityPub objects from servers that require authorized fetch generally can't be cached."

**Audit items for a Workers relay:**

* If `/actor` responses depend on whether the request was signed (authorized fetch), `Vary` **must** include `Signature` (and `Signature-Input` if you branch on it) **and** the response must not be publicly cacheable when a signature was presented — otherwise a CDN can serve an authenticated 200 to an unauthenticated requester, or vice versa.
* On Cloudflare, `Cache-Control` from the Worker is respected by the Cloudflare cache for eligible content types; a `Vary` other than `Accept-Encoding`/`Accept` typically makes the response uncacheable at the edge. The safe configuration is short `max-age` + explicit `Vary`, or `private, no-store` when signature-dependent (Mastodon's approach).
* **Key-rotation correctness:** a long `max-age` (or long CDN/KV cache TTL) on `/actor` directly breaks the recovery path that Mastodon (and the CG report step 10) rely on — re-fetch the actor when a signature fails. Mastodon's own value is **3 minutes**. A relay caching its own actor for hours, or serving it through a CDN with a long TTL and no purge hook, will 401-loop peers after a rotation.

### 8.3 Rate limiting

* ActivityPub §B.7 **[STD]**: "Servers should implement protections against denial-of-service attacks from other, federated servers. This can be done using, for example, some kind of ratelimiting mechanism. Servers should be **especially careful to implement this protection around activities that involve side effects**. Servers **SHOULD** also take care not to overload servers with submissions, for example by using an **exponential backoff** strategy." — This is the only spec text; no numbers are given.
* ActivityPub §B.8: rate-limit C2S submissions, both to prevent DoS and to avoid tripping other servers' protections.
* RFC 7033 §9.3 **[STD]**: rate-limiting WebFinger by IP is **RECOMMENDED** to mitigate harvesting/abuse.
* Mastodon's *documented* rate limits (https://docs.joinmastodon.org/api/rate-limits/) cover the **REST API only**, not the federation inbox: headers `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset`; "An API method can be subject to multiple overlapping rate limits. The headers return information about the one you are closest to exceeding." Per account: 300 requests / 5 min (all endpoints); `POST /api/v1/media` 30 / 30 min; status deletion or unreblog 30 / 30 min. Per IP: 300 / 5 min; `POST /api/v1/accounts` 5 / 30 min. (Page last updated 2022-11-20.)
* Mastodon's *federation-side* throttles are in code, not docs **[IMPL]**: the per-source-IP **Stoplight** circuit breaker (threshold **1**, cool-off **5 minutes**) around key/actor fetches during signature verification, and `DeliveryFailureTracker` (**7 days** / **5 minutes**) on the outbound side.
* **No specification anywhere in this corpus prescribes a numeric inbound-inbox rate limit.** An auditor can only check that one exists, that it is applied around side-effecting activities, and that outbound retries use backoff.

### 8.4 SSRF protections

* ActivityPub §B.3 **[STD]**: "permitting requests to localhost in a production client or server instance can be dangerous. Making requests to URIs on localhost which do not require authorization may unintentionally access or modify resources assumed to be protected to be usable by localhost-only. If your ActivityPub server or client does permit making requests to localhost URIs for development purposes, **consider making it a configuration option which defaults to off**."
* ActivityPub §B.4 **[STD]**: "Some libraries which handle fetching requests at various URI schemes may try to be smart and reference schemes which may be undesirable, such as `file`. Client and server authors should carefully check how their libraries handle requests, and **potentially whitelist only certain safe URI types, such as `http` and `https`**."
* ActivityPub §B.5 **[STD]**: recursion depth limits when resolving objects.
* Reference implementation detail (Mastodon) **[IMPL]**, §4.8: per-resolved-IP private-address check raising `Mastodon::PrivateNetworkAddressError`, dev-mode and configured-exception escape hatches, 2×IPv6 + 2×IPv4 address cap, 5 s DNS timeout, hidden-service (`.onion`/`.i2p`) blocking, `Request.valid_url?` requiring `http`/`https` + host.
* **Cloudflare Workers specifics (verify against current docs — the platform behaviour differs from a normal origin):**
  * Outbound `fetch()` from a Worker resolves and connects from Cloudflare's edge; Workers cannot reach `localhost` of the developer's machine in production, but they **can** reach Cloudflare-internal and zone-local endpoints, and `fetch` to a Worker on the same zone without a service binding fails (per the limits page: "Using global `fetch()` to call another Worker on the same zone without service bindings fails").
  * **There is no built-in private-IP egress filter equivalent to Mastodon's `PrivateAddressCheck`.** A Workers relay that fetches arbitrary actor/key/object URLs must implement its own resolution-and-check step, or use Cloudflare's SSRF-protection facilities. Because Workers `fetch()` does not expose the resolved IP address, a pure-`fetch` implementation cannot replicate Mastodon's "check every resolved address before connecting" guarantee — this is a genuine platform limitation worth recording as an audit finding rather than assuming conformance. (Retrieve the current Workers `fetch`/runtime docs before asserting specifics; my knowledge of the exact API surface may be outdated.)
  * Subrequest and connection limits (§8.6) act as a partial natural throttle on fetch amplification.

### 8.5 Body size limits

| Actor | Limit | Behaviour | Source |
|---|---|---|---|
| Mastodon inbox | **1 MiB** (`ActivityPub::Activity::MAX_JSON_SIZE`) | `head 413` when `request.content_length` exceeds it | `inboxes_controller.rb#skip_large_payload` **[IMPL]** |
| Mastodon outbound fetches | **1 MiB** default (`body_with_limit`) | raises `Mastodon::LengthValidationError`; also rejects up-front when `Content-Length` alone exceeds it | `request.rb` `ClientLimit` **[IMPL]** |
| Mastodon `FEDERATION.md` | "Serialized JSON-LD — 1MB — **Activity is rejected/dropped**" | documented operator-facing limit | **[IMPL/doc]** |
| ActivityPub spec | none numeric | §B.9: "servers should take care to **limit the size of Collection pages** they return to clients. Clients should still be prepared to limit the size of responses they are willing to handle… for example by **timing out and generating an error**" | **[STD]** |
| RFC 9530 | none numeric | §6.7: implementations "can restrict validation of the algorithm types, the number of validations, or **the size of content**" | **[STD]** |
| FEP-e2ce | none numeric | "A malicious Actor can stream massive amounts of data to exhaust the Validator's resources. The Validator **may** implement an Actor size limit" | **[FEP-DRAFT]** |
| C2SP httpsig-pq | header-size warning | ML-DSA Base64 signature fields are 3228/4412/6172 octets; "per-field and total header limits of around 8 kilobytes are common" | **[PROTOCOL]** |

**Cloudflare-side request body limits (account plan, not Workers plan)** — https://developers.cloudflare.com/workers/platform/limits/ (page dated Oct 12, 2026): Free **100 MB**, Pro **100 MB**, Business **200 MB**, Enterprise up to **5 GB** (self-serve). Exceeding returns **`413 Request entity too large`** (a Cloudflare-generated error, i.e. *before* the Worker runs). URL size **16 KB**; request header size **128 KB total**; response header size **128 KB total**; response body size **no enforced limit**.

⇒ **A relay on Workers MUST enforce its own application-level body cap** (1 MiB to match Mastodon is the interoperable choice) and return **413** itself, because Cloudflare's 100 MB platform limit is ~100× too permissive and its 413 is generated by the edge, not by the Worker.

### 8.6 Cloudflare Workers platform constraints that bear on the audit

Retrieved 2026-10-27 from https://developers.cloudflare.com/workers/platform/limits/ ("Last updated Oct 12, 2026"):

| Limit | Workers Free | Workers Paid |
|---|---|---|
| Requests | 100,000/day (Error **1027** above) | No limit |
| **CPU time per HTTP request** | **10 ms** | **5 min max; default 30 s** (`limits.cpu_ms`) |
| CPU time per Cron Trigger | 10 ms | 30 s (<1 h interval) / 15 min (≥1 h) |
| Memory per isolate | 128 MB | 128 MB |
| **Subrequests per invocation** | **50** | **10,000** (up to 10M) |
| Simultaneous outgoing connections awaiting response headers | **6** | **6** |
| Environment variables | 64 / 5 KB each | 128 / 5 KB each |
| Worker size (uncompressed) | 64 MiB | 64 MiB |
| Worker startup (global scope) | 1 s (error `10021`) | 1 s |
| Workers per account | 100 | 500 |
| Cache API object size / calls per request | 512 MB / 50 | 512 MB / 1,000 |
| Log data per request | 256 KB | 256 KB |
| Wall time: HTTP request | **unlimited** while the client stays connected | same |
| Wall time: Cron / DO alarm / **Queue consumer** | **15 min** | **15 min** |
| `ctx.waitUntil()` extension | up to **30 s** after response/disconnect | same |

Exceeding CPU or memory returns **Error 1102** ("Worker exceeded resource limits"); invocation outcomes `exceededCpu` / `exceededMemory`. "Waiting on network requests (such as `fetch()` calls, KV reads, or database queries) does **not** count toward CPU time." Errors reference: https://developers.cloudflare.com/workers/observability/errors/

**Audit consequences specific to a Workers relay (inferences from the above limits, clearly marked as such):**

* **RSA-SHA256 verify/sign is CPU, not I/O.** Every inbound signed POST and every outbound signed delivery consumes CPU time against a 10 ms (Free) / 30 s default (Paid) budget. 10 ms on the Free plan is very tight for RSA-2048 verify **plus** JSON parse **plus** D1/KV writes. An auditor should verify the configured `limits.cpu_ms` and measure per-request CPU (Workers Logs / Tail Workers expose CPU and wall time; DevTools CPU profiling is available).
* **Fan-out is subrequest-bound.** A relay delivering to N distinct shared inboxes needs ≥N `fetch()` subrequests (plus actor/key fetches). 50/request on Free is a hard ceiling on fan-out per invocation; 10,000 on Paid. Each redirect in a chain counts separately.
* **Only 6 connections may be awaiting response headers at once.** Parallel fan-out beyond 6 is *queued*, not rejected — but it converts wall time into latency and interacts with the Queue consumer's 15-minute wall-time cap.
* **Queue consumers have a 15-minute wall-time cap** and their own CPU limits; a batch that retries many dead inboxes can hit it. Design must checkpoint.
* **128 MB isolate memory** + "Memory limit would be exceeded before EOF" when buffering: a relay must not buffer a 100 MB (platform-max) request body. Enforce the app-level cap *before* reading the body.
* **`waitUntil()` gives only 30 s** after the response — enough for a small async fan-out kick-off, not for a full retry sweep. Durable work belongs in Queues.
* **Request header size 128 KB total** is ample for RSA signatures but would be a constraint for ML-DSA-87 (6172-octet Base64) *if* multiple such signatures were present; not a practical concern today.

---

## 9. Consolidated MUST/SHOULD audit checklist

Legend: **[S]** = standards-track requirement; **[C]** = CG-report / FEP recommendation; **[M]** = Mastodon interop requirement (de facto); **[P]** = platform (Cloudflare) constraint.

### 9.1 Inbound signature verification

| # | Requirement | Class | Source |
|---|---|---|---|
| I1 | Select the signature grammar by **`Signature-Input` presence**; never by `Signature` presence | [S][M] | RFC 9421 App. A; Mastodon `SignedRequest` |
| I2 | Reject when `Signature` and `Signature-Input` label sets differ | [S] | RFC 9421 §4 |
| I3 | Use a strict RFC 8941 parser; parse failure ⇒ verification failure (Mastodon maps it to **400**, not 401) | [S][M] | RFC 8941 §4.2; RFC 9421 §7.5.3 (+erratum 8103) |
| I4 | Rebuild the signature base from the received message; `"@signature-params":` line = the exact `Signature-Input` member value minus the label | [S] | RFC 9421 §3.2 step 7 |
| I5 | Reject duplicate covered-component identifiers | [S] | RFC 9421 §2, §2.5 step 2.1 |
| I6 | Reject unknown component parameters, incompatible parameter combos, unknown derived components, absent covered fields | [S] | RFC 9421 §2.5 |
| I7 | Reject non-ASCII signature bases | [S] | RFC 9421 §2.5 step 4 |
| I8 | Never resolve an `@`-prefixed component name as an HTTP field | [S] | RFC 9421 §7.5.1 |
| I9 | Combine repeated covered fields with `", "`; unfold obs-fold to a single space | [S] | RFC 9421 §2.1, §7.5.5 |
| I10 | Derive `@target-uri`/`@authority` from the **externally visible** URL (Workers sit behind Cloudflare's edge) | [S] | RFC 9421 §1.4, §7.4.3 |
| I11 | Enforce an allow-list of algorithms; fail when `alg`, key type, and config disagree | [S] | RFC 9421 §3.2 step 6, §7.3.6 |
| I12 | Verify the key is appropriate for the context (type, size ≥2048 for RSA, owner binding) — not merely cryptographically valid | [S][C] | RFC 9421 §3.2 step 5, §7.3.4; CG §2.1; FEP-e2ce |
| I13 | Require `keyid`'s document to link back: `owner`/`controller` → actor, and actor's `publicKey[]`/`assertionMethod[]` → key id | [S-adjacent][M] | CG §2.3 steps 5,8; Mastodon `FetchRemoteKeyService#confirmed_owner?` |
| I14 | Re-validate covered field *values* after the crypto passes (padding attacks) | [S] | RFC 9421 §7.5.7 |
| I15 | Enforce a time window from `created` (legacy: `date`), honour `expires`, and document the exact bounds | [S] | RFC 9421 §3.2.1, §7.2.4; draft-12 §2.1.4/§2.1.5 ("future `created` MUST NOT be processed", "past `expires` MUST NOT be processed") |
| I16 | **Recompute** the body digest and compare to `Content-Digest` (or legacy `Digest`); accept only `sha-256`/`SHA-256`; reject `md5`/`sha` in signed contexts | [S] | RFC 9421 §7.2.8; RFC 9530 §5 |
| I17 | Constant-time comparison of digest values | [C] | Activity-Relay docs **[PROJ]**; general practice |
| I18 | Legacy coverage rules: `date` or `(created)`; `(request-target)` or `digest`; `host` on GET; `digest` on POST | [M] | Mastodon `verify_signature_strength!` |
| I19 | Legacy `(request-target)`: accept both with and without query string | [M] | Mastodon `HttpSignature#verified?` |
| I20 | Legacy: accept `hs2019` and `rsa-sha256`; treat `hs2019` as RSA-SHA256; reject `(created)`/`(expires)` pseudo-headers when `algorithm` starts with rsa/hmac/ecdsa | [S][C][M] | draft-12 §2.3 rules 2–3; CG §2.2 step 4; Mastodon |
| I21 | RFC 9421 coverage floor for Mastodon interop: `created` param + `@method` + `@target-uri`, and `content-digest` on POST | [M] | Mastodon `HttpMessageSignature#verify_signature_strength!` |
| I22 | **Do not require `tag` or `nonce` unconditionally** — Mastodon ≥4.7 emits neither | [M] | §3.4, §4.3 |
| I23 | If `nonce` is required, reserve it **only after** crypto + digest succeed, and retain markers for at least the acceptance window | [C] | Activity-Relay docs **[PROJ]**; RFC 9421 §7.2.2 |
| I24 | Return **401** for signature failure, **400** for malformed headers, **403** for policy-blocked origins, **413** for oversize, **202** for accepted | [S][M] | RFC 9421 §1.4; CG §2.2; Mastodon `signature_verification.rb` |
| I25 | On verification failure with a cached key, re-fetch the actor/key **once** and retry | [C][M] | CG §2.2 step 10; Mastodon `keypair_refresh_key!` |
| I26 | Circuit-break key fetches per source IP so a failing peer can't amplify outbound fetches | [M] | Mastodon Stoplight (threshold 1, 5 min) |
| I27 | Negative test cases exist (invalid signature ⇒ rejection) | [S] | RFC 9421 §7.1.1 |
| I28 | `Delete`-of-actor handling: 410 from key fetch ⇒ process; 404 ⇒ do **not** process; `keyId` must match the `object` or the server's instance actor, else discard | [C] | CG §3.3 |

### 9.2 Outbound signing

| # | Requirement | Class | Source |
|---|---|---|---|
| O1 | Never emit both signature grammars on one request | [C] | Activity-Relay docs; RFC 9421 App. A |
| O2 | Legacy: sign `host`, `date`, `digest` (POST), `content-type`, `(request-target)`; all names lowercased; `Digest: SHA-256=<b64>` | [C][M] | CG §2.1; Mastodon `request.rb` |
| O3 | Legacy: `keyId` = absolute key URI; `signature` = Base64; `algorithm` = `rsa-sha256` or `hs2019` | [C][M] | draft-12 §2.1; Mastodon `http_signature_draft.rb` |
| O4 | RFC 9421: cover at minimum `@method`, `@target-uri`, and `content-digest` on POST | [M] | Mastodon's own requirement set (its outbound matches it) |
| O5 | RFC 9421: also cover `content-type` when covering `content-digest` | [S] | RFC 9530 §6.3 |
| O6 | RFC 9421: prefer `@authority` over `host` | [S] | RFC 9421 §2.2.3, §7.2.4, §7.5.4 |
| O7 | RFC 9421: include `created`; include `expires` if you want a hard bound (verifiers may tighten but not loosen) | [S] | RFC 9421 §3.1 steps 2–4, §3.2.1 |
| O8 | RFC 9421: ECDSA signatures are raw `r‖s` (64/96 octets), **not DER** | [S] | RFC 9421 §3.3.4/§3.3.5 |
| O9 | Double-knock on 401 (and Mastodon does so on 400 **or** 401) rather than hard-failing | [C][M] | CG §3.5; Mastodon `Request#perform` |
| O10 | Never blind-retry a delivery POST with a different grammar (duplicate-delivery risk) | [C] | Activity-Relay docs; CG §3.5 caveat |
| O11 | Retry failed deliveries with **exponential backoff** | [S] | ActivityPub §B.7 |
| O12 | Stop delivering to inboxes that fail persistently (Mastodon drops a domain after 7 failing days) | [C][M] | ActivityPub §7.5 note; `DeliveryFailureTracker` |
| O13 | Sign GETs with the relay/server actor so authorized-fetch peers don't deadlock | [C] | CG §3.1–§3.2 |
| O14 | Respect `Accept-Signature` challenges if you emit them: same label, same components, all requested parameters | [S] | RFC 9421 §5.2 |

### 9.3 Relay protocol behaviour

| # | Requirement | Class | Source |
|---|---|---|---|
| P1 | Accept `Follow` with `object` == `https://www.w3.org/ns/activitystreams#Public` (also accept `Public` / `as:Public`) | [C][S-adjacent][M] | FEP-ae0c; ActivityPub §5.6 compaction note; Mastodon `TagManager#public_collection?` |
| P2 | Respond with `Accept` or `Reject` whose `object` is (or embeds) the **exact `id`** of the received `Follow` | [S][M] | ActivityPub §7.5; Mastodon `Activity::Accept#relay` |
| P3 | Accept that acknowledgement may be arbitrarily delayed (manual approval) | [C] | FEP-ae0c |
| P4 | Handle `Undo(Follow)` — embedded object **or** bare URI reference; verify the `actor` is a known subscriber; **same actor** on `Undo` and the undone activity | [S][C] | ActivityPub §6.10; FEP-ae0c; Mastodon `Activity::Undo#handle_reference` |
| P5 | Support the LitePub style: `Follow` whose `object` is the relay actor URI ⇒ `Accept`/`Reject` **MUST** be sent, plus a **reciprocal `Follow`** to the client actor | [C] | FEP-ae0c |
| P6 | Verify the inbound HTTP signature and identify the originating actor **before** relaying | [C] | FEP-ae0c ("MUST") |
| P7 | Re-sign relayed payloads with the **relay actor's** signature | [C] | FEP-ae0c |
| P8 | **Never** deliver a relayed activity back to the originating subscriber | [S][C] | ActivityPub §7.1 ("MUST also exclude actors… the same as the `actor`"); FEP-ae0c ("MUST not") |
| P9 | Do not perform audience-targeting delivery as a relay (fan-out is to subscribers, not to `to`/`cc`) | [C] | FEP-ae0c |
| P10 | Only relay activities from followers (unless deliberately supporting open publishers — document it as an extension) | [C] | FEP-ae0c ("SHOULD") |
| P11 | Never relay the same activity twice; guard retries, repeated inbound IDs, and multi-relay reflection | [C] | FEP-ae0c ("SHOULD"); ActivityPub §5.2 (dedupe by `id` **MUST** for inbox reads) |
| P12 | Emit addressing properties as **lists**, even for a single URI | [C] | FEP-ae0c ("MUST") |
| P13 | Every relayed/fanned-out activity carries a globally unique `id` on your own authority, HTTPS | [S] | ActivityPub §3.1 |
| P14 | Mastodon-family: relay only `Create`, `Update`, `Delete`, `Move` (other types MAY be dropped; Mastodon will still accept relayed `Announce` but will refetch the object) | [C] | FEP-ae0c |
| P15 | If wrapping in a relay-authored `Announce`, understand that the receiver's HTTP signer and JSON `actor` must agree, and that Mastodon will *not* re-boost an `Announce` from a subscribed relay | [C][M] | FEP-ae0c; Mastodon `Activity::Announce#requested_through_relay?` |
| P16 | LitePub-family inbound `Announce`: object by URI (not embedded), addressed to the relay actor's followers collection, with `published` present | [C] | FEP-ae0c |
| P17 | Do not attempt delivery to the Public collection IRI | [S] | ActivityPub §5.6 ("MUST NOT deliver") |
| P18 | `sharedInbox` GET (if exposed) presents **only** Public-addressed objects | [S] | ActivityPub §4.1 ("MUST NOT present objects which are not addressed to the Public endpoint") |
| P19 | `inbox`/`outbox`/`followers`/`following`/`sharedInbox` collections are `OrderedCollection`/`Collection` in reverse-chronological order; 405 on POST to a non-federated inbox | [S] | ActivityPub §5, §5.2 |
| P20 | Remove `bto`/`bcc` before delivery; don't display them | [S] | ActivityPub §6, §B.11 |
| P21 | On `Delete` of an object: remove local representation, MAY substitute a `Tombstone`; serve **410** with a Tombstone body or **404** | [S] | ActivityPub §6.4, §7.4 |
| P22 | On `Update`: verify the updater is authorised — at minimum same-origin between `Update` and its `object` | [S] | ActivityPub §7.3 |
| P23 | On `Move`: require `object`/`target` to be linked (e.g. `target.alsoKnownAs` contains `object`); preserve both exactly when relaying | [C][M] | FEP-7628; Mastodon `Activity::Move` |
| P24 | Limit collection indirection layers when expanding recipient collections | [S] | ActivityPub §7.1 |
| P25 | De-duplicate the final recipient list | [S] | ActivityPub §7.1 |
| P26 | Deliver asynchronously and retry on network error | [S] | ActivityPub §7.1 |
| P27 | If you verify embedded proofs, top-level FEP-8b32 `proof` takes precedence over the HTTP signature (Mastodon does the opposite — prefers LD Signatures). Pick a policy and document it | [C] | FEP-8b32; Mastodon docs §verifying-object-identity-proofs |
| P28 | Do not claim to verify origin document proofs if you only verify the HTTP transport signature | [C] | Activity-Relay design record **[PROJ]**; FEP-8b32 |

### 9.4 Actor document, discovery, metadata

| # | Requirement | Class | Source |
|---|---|---|---|
| A1 | Actor has `id`, `type`, `inbox`, `outbox` (**MUST**); `following`, `followers` (**SHOULD**); `preferredUsername` (**SHOULD**, and required for Mastodon interop) | [S][C] | ActivityPub §4.1; FEP-ae0c |
| A2 | `endpoints.sharedInbox` present (**SHOULD** for Mastodon-family relays) | [C] | FEP-ae0c |
| A3 | Actor `type` accurately reflects the actor; expect some peers to require `Application` (LitePub clients **MUST** be `Application` with an id ending `/relay`) | [C] | FEP-ae0c |
| A4 | Serve the actor as `application/activity+json`; honour `Accept: application/ld+json; profile="https://www.w3.org/ns/activitystreams"` | [S] | ActivityPub §3.2 |
| A5 | **Serve the actor and key documents without requiring a signature** | [C] | CG §3.2 |
| A6 | Keep the actor document under 1 MiB | [M] | Mastodon `body_with_limit` |
| A7 | Cache actor documents briefly (Mastodon: 3 min); if the response depends on the request signature, `Vary` must include `Signature` and the response must not be publicly cacheable | [C][M] | CG §3.4; Mastodon `CacheConcern` |
| A8 | Publish `publicKey` (`id`, `owner`, `publicKeyPem`) for broad interop; optionally also `assertionMethod`/`Multikey` per FEP-521a (Mastodon ≥4.7 accepts but does not emit it) | [S-adjacent][C] | CG §2.3; FEP-521a; Mastodon `FEDERATION.md` |
| A9 | RSA key ≥2048 bits; reject keys >8192 bits | [C] | CG §2.1; FEP-e2ce |
| A10 | `publicKey.id` is an absolute URI with the **same authority** as the actor `id` | [C] | FEP-e2ce |
| A11 | WebFinger at `/.well-known/webfinger`, HTTPS only, `application/jrd+json`, `Access-Control-Allow-Origin`, `resource` required exactly once, 400 on malformed / 404 on unknown, `rel` filtering supported or silently ignored | [S] | RFC 7033 §4–§5, §10 |
| A12 | WebFinger JRD for the relay actor contains `subject` and a `rel: "self"` link with `type: "application/activity+json"` (or the ld+json profile) pointing at the actor | [M][C] | Mastodon WebFinger docs; FEP-ae0c ("relay server MUST implement WebFinger") |
| A13 | Support server-level actor discovery: `GET /.well-known/webfinger?resource=https://<host>/` returning a link with `rel: "https://www.w3.org/ns/activitystreams#Service"` (or `self` for a single-actor server) | [C] | FEP-d556 (`FINAL`) |
| A14 | NodeInfo: `/.well-known/nodeinfo` JRD with `rel: "http://nodeinfo.diaspora.software/ns/schema/2.1"`; document valid against the 2.1 schema (`additionalProperties: false` outside `metadata`); `Content-Type: application/json; profile="http://nodeinfo.diaspora.software/ns/schema/2.1#"` | [C][PROTOCOL] | FEP-0151 ("SHOULD implement 2.1"); NodeInfo protocol |
| A15 | Never publish intentionally skewed NodeInfo usage stats; publish `{"usage":{"users":{}}}` to hide them | [C] | FEP-0151 |
| A16 | Do not use NodeInfo for capability negotiation; advertise RFC 9421 support via FEP-844e `generator.implements` with `href: "https://datatracker.ietf.org/doc/html/rfc9421"` | [C] | FEP-0151; FEP-844e |
| A17 | Maintain a root `FEDERATION.md` listing implemented protocols and supported FEPs | [C] | FEP-67ff (`FINAL`) |
| A18 | Optionally publish a `webfinger` property on the actor (FEP-2c59); if present it must resolve, without redirects/aliases, to the actor URL verbatim (Mastodon ≥4.6 prefers it over `preferredUsername`) | [C] | FEP-2c59; Mastodon WebFinger docs |

### 9.5 Transport, resource and platform safety

| # | Requirement | Class | Source |
|---|---|---|---|
| T1 | Whitelist `http`/`https` schemes on every outbound fetch | [S] | ActivityPub §B.4 |
| T2 | Block/never default-on localhost and private-network targets | [S] | ActivityPub §B.3 |
| T3 | On Workers, implement an explicit egress-address policy — the platform gives no Mastodon-equivalent private-IP filter and `fetch()` does not expose the resolved IP | [P] | §8.4; Cloudflare Workers limits/runtime docs |
| T4 | Bound recursion depth when resolving embedded/linked objects | [S] | ActivityPub §B.5 |
| T5 | Enforce an application-level request body cap (1 MiB recommended) and return **413** from the Worker | [M][P] | Mastodon `MAX_JSON_SIZE`; Cloudflare's own cap is 100 MB+ and edge-generated |
| T6 | Bound collection page sizes on responses | [S] | ActivityPub §B.9 |
| T7 | Apply timeouts on every outbound fetch and cap redirect hops (Mastodon: 5 s connect / 10 s read / 10 s write / 30 s read-deadline, 3 hops) | [C][M] | CG §2.2 step 8 spirit; Mastodon `Request::TIMEOUT` |
| T8 | Rate-limit inbound federation traffic, especially around side-effecting activities | [S] | ActivityPub §B.7, §B.8 |
| T9 | Rate-limit WebFinger by IP | [S] | RFC 7033 §9.3 |
| T10 | Sanitize any HTML from remote content before rendering it in a browser | [S] | ActivityPub §B.10; Mastodon sanitizer allowlist (docs) |
| T11 | Use TLS for all federation traffic; signatures are not a substitute | [S] | RFC 9421 §7.1.2; RFC 7033 §9.1 |
| T12 | Stay within Workers CPU (10 ms Free / 30 s default Paid, `limits.cpu_ms` up to 300000), 128 MB isolate memory, 50/10,000 subrequests, 6 concurrent header-awaiting connections, 15 min queue-consumer wall time, 30 s `waitUntil` | [P] | Cloudflare Workers limits (Oct 12, 2026) |
| T13 | Guard against Error 1102 (CPU/memory) by measuring per-request CPU for signature verification | [P] | Cloudflare Workers limits + errors docs |
| T14 | Keep the Worker bundle ≤64 MiB uncompressed and global-scope startup ≤1 s (error `10021`) — relevant if the relay generates an RSA key at first request | [P] | Cloudflare Workers limits |

---

## 10. Source index

### Standards Track / W3C Recommendations

| Document | URL |
|---|---|
| RFC 9421 — HTTP Message Signatures (Feb 2024) | https://www.rfc-editor.org/rfc/rfc9421.html |
| RFC 9421 errata (8102, 8103 — both verified) | https://www.rfc-editor.org/errata/rfc9421 |
| RFC 9530 — Digest Fields (Feb 2024, obsoletes RFC 3230) | https://www.rfc-editor.org/rfc/rfc9530.html |
| RFC 8941 — Structured Field Values for HTTP (Feb 2021) | https://www.rfc-editor.org/rfc/rfc8941.html |
| RFC 7033 — WebFinger (Sep 2013) | https://www.rfc-editor.org/rfc/rfc7033.html |
| IANA media type `application/activity+json` | https://www.iana.org/assignments/media-types/application/activity+json |
| IANA HTTP Signature registries (algorithms, metadata params, derived components, component params) | https://www.iana.org/assignments/http-message-signature/ |
| IANA Hash Algorithms for HTTP Digest Fields | https://www.iana.org/assignments/http-digest-hash-alg/ |
| W3C ActivityPub (REC 2018-01-23) | https://www.w3.org/TR/activitypub/ |
| W3C Activity Streams 2.0 | https://www.w3.org/TR/activitystreams-core/ · https://www.w3.org/TR/activitystreams-vocabulary/ |
| W3C Verifiable Credential Data Integrity 1.0 | https://www.w3.org/TR/vc-data-integrity/ |
| W3C Data Integrity EdDSA Cryptosuites v1.0 | https://www.w3.org/TR/vc-di-eddsa/ |
| W3C Controlled Identifiers v1.0 | https://www.w3.org/TR/cid-1.0/ |
| RFC 8785 — JSON Canonicalization Scheme (JCS) | https://www.rfc-editor.org/rfc/rfc8785.html |

### Expired drafts / non-IETF protocol documents

| Document | URL |
|---|---|
| draft-cavage-http-signatures-12 (**Expired & archived**, no formal standing; replaced by RFC 9421) | https://datatracker.ietf.org/doc/html/draft-cavage-http-signatures-12 |
| NodeInfo protocol 2.1 + discovery/retrieval rules | http://nodeinfo.diaspora.software/protocol.html |
| NodeInfo 2.1 JSON Schema | https://raw.githubusercontent.com/jhass/nodeinfo/main/schemas/2.1/schema.json |
| C2SP: Post-Quantum Algorithms for HTTP Message Signatures v1.0.1 (`ml-dsa-44/65/87`) | https://c2sp.org/httpsig-pq |
| HTTP Message Signatures sandbox + library list | https://httpsig.org/ |

### W3C Community Group report (non-normative)

| Document | URL |
|---|---|
| "ActivityPub and HTTP Signatures", SocialCG Final Community Group Report, 07 June 2024 | https://www.w3.org/community/reports/socialcg/CG-FINAL-apsig-20240607/ |
| Editor's draft (live) | https://swicg.github.io/activitypub-http-signature/ |
| Issue tracker | https://github.com/swicg/activitypub-http-signature/issues/ |

### FEPs

| FEP | Title | Status | Rendered | Source |
|---|---|---|---|---|
| ae0c | Fediverse Relay Protocols: Mastodon and LitePub | **FINAL** (2025-03-14) | https://fediverse.codeberg.page/fep/fep/ae0c | https://codeberg.org/fediverse/fep/raw/branch/main/fep/ae0c/fep-ae0c.md |
| d556 | Server-Level Actor Discovery Using WebFinger | **FINAL** (2025-03-15) | https://fediverse.codeberg.page/fep/fep/d556 | …/fep/d556/fep-d556.md |
| 521a | Representing actor's public keys | **FINAL** (2025-06-14) | https://fediverse.codeberg.page/fep/fep/521a | …/fep/521a/fep-521a.md |
| 67ff | FEDERATION.md | **FINAL** (2024-09-22) | https://fediverse.codeberg.page/fep/fep/67ff | …/fep/67ff/fep-67ff.md |
| 7628 | Move actor | **FINAL** (2026-08-26) | https://fediverse.codeberg.page/fep/fep/7628 | …/fep/7628/fep-7628.md |
| 0151 | NodeInfo in Fediverse Software (2025 edition) | **FINAL** (2026-03-07) | https://fediverse.codeberg.page/fep/fep/0151 | …/fep/0151/fep-0151.md |
| f1d5 | NodeInfo in Fediverse Software (2020) | **FINAL** (superseded by 0151) | https://fediverse.codeberg.page/fep/fep/f1d5 | …/fep/f1d5/fep-f1d5.md |
| 8fcf | Followers collection synchronization across servers | **FINAL** | https://fediverse.codeberg.page/fep/fep/8fcf | …/fep/8fcf/fep-8fcf.md |
| 8b32 | Object Integrity Proofs | **DRAFT** | https://fediverse.codeberg.page/fep/fep/8b32 | …/fep/8b32/fep-8b32.md |
| 844e | Capability discovery | **DRAFT** | https://fediverse.codeberg.page/fep/fep/844e | …/fep/844e/fep-844e.md |
| 2c59 | Discovery of a Webfinger address from an ActivityPub actor | **DRAFT** | https://fediverse.codeberg.page/fep/fep/2c59 | …/fep/2c59/fep-2c59.md |
| fe34 | Origin-based security model | **DRAFT** | https://fediverse.codeberg.page/fep/fep/fe34 | …/fep/fe34/fep-fe34.md |
| ae97 | Client-side activity signing | **DRAFT** | https://fediverse.codeberg.page/fep/fep/ae97 | …/fep/ae97/fep-ae97.md |
| 1580 | Move Actor Objects with a `migration` Collection | **DRAFT** | https://fediverse.codeberg.page/fep/fep/1580 | …/fep/1580/fep-1580.md |
| ef61 | Portable Objects | **DRAFT** | https://fediverse.codeberg.page/fep/fep/ef61 | …/fep/ef61/fep-ef61.md |
| **e2ce** | HTTP Signatures: Implementation and Best Practices | **DRAFT — not in the main index; fork-only, several `[TODO]` sections** | — | https://codeberg.org/aumetra/fep/raw/branch/fep-e2ce/fep/e2ce/fep-e2ce.md |
| a4ed | The Fediverse Enhancement Proposal Process | **FINAL** | https://fediverse.codeberg.page/fep/fep/a4ed | — |
| — | **FEP-f8ac: does not exist** | — | — | verified by enumerating every id in the FINAL and DRAFT indices |

FEP index: https://codeberg.org/fediverse/fep · rendered index: https://fediverse.codeberg.page/fep/ · stable IRIs: `https://w3id.org/fep/<id>`.
⚠️ `codeberg.org` HTML pages return anti-scraper garbage to automated fetchers; use the `/raw/branch/...` URLs or the `fediverse.codeberg.page` render.

### Mastodon

| Artefact | URL |
|---|---|
| Security spec page (version history, RFC 9421 requirements, LD Signatures, FEP-8b32) | https://docs.joinmastodon.org/spec/security/ |
| ActivityPub spec page (activities, addressing/visibility, extensions, secure mode, Collection-Synchronization) | https://docs.joinmastodon.org/spec/activitypub/ |
| WebFinger spec page (Mastodon's requirements, FEP-2c59) | https://docs.joinmastodon.org/spec/webfinger/ |
| REST API rate limits | https://docs.joinmastodon.org/api/rate-limits/ |
| `FEDERATION.md` (authoritative version tables + size limits) | https://github.com/mastodon/mastodon/blob/main/FEDERATION.md |
| `app/lib/signed_request.rb` (both grammars, time windows, coverage rules) | https://github.com/mastodon/mastodon/blob/main/app/lib/signed_request.rb |
| `app/controllers/concerns/signature_verification.rb` (key resolution, rotation, status codes) | https://github.com/mastodon/mastodon/blob/main/app/controllers/concerns/signature_verification.rb |
| `app/lib/request.rb` (outbound signing, timeouts, SSRF, body limits) | https://github.com/mastodon/mastodon/blob/main/app/lib/request.rb |
| `app/lib/http_signature_draft.rb` (legacy signing string) | https://github.com/mastodon/mastodon/blob/main/app/lib/http_signature_draft.rb |
| `app/models/keypair.rb` (key types, Linzer keys, revocation/expiry) | https://github.com/mastodon/mastodon/blob/main/app/models/keypair.rb |
| `app/controllers/activitypub/inboxes_controller.rb` (202/413/unknown-actor paths) | https://github.com/mastodon/mastodon/blob/main/app/controllers/activitypub/inboxes_controller.rb |
| `app/lib/activitypub/activity.rb` (`MAX_JSON_SIZE`, dispatch table) | https://github.com/mastodon/mastodon/blob/main/app/lib/activitypub/activity.rb |
| `app/lib/activitypub/activity/{announce,accept,follow,undo,delete,move}.rb` | https://github.com/mastodon/mastodon/tree/main/app/lib/activitypub/activity |
| `app/services/activitypub/fetch_remote_key_service.rb` (key/owner bidirectional check) | https://github.com/mastodon/mastodon/blob/main/app/services/activitypub/fetch_remote_key_service.rb |
| `app/lib/activitypub/linked_data_signature.rb` (`RsaSignature2017`) | https://github.com/mastodon/mastodon/blob/main/app/lib/activitypub/linked_data_signature.rb |
| `app/lib/activitypub/object_integrity_proof.rb` (FEP-8b32 verification) | https://github.com/mastodon/mastodon/blob/main/app/lib/activitypub/object_integrity_proof.rb |
| `app/lib/activitypub/tag_manager.rb` (Public collection constant, addressing) | https://github.com/mastodon/mastodon/blob/main/app/lib/activitypub/tag_manager.rb |
| `app/models/relay.rb` (relay client: Follow/Undo payloads, states) | https://github.com/mastodon/mastodon/blob/main/app/models/relay.rb |
| `app/lib/delivery_failure_tracker.rb` (7-day / 5-minute thresholds) | https://github.com/mastodon/mastodon/blob/main/app/lib/delivery_failure_tracker.rb |
| `app/controllers/accounts_controller.rb` + `app/controllers/concerns/cache_concern.rb` (actor caching, `Vary`, no-store rule) | https://github.com/mastodon/mastodon/blob/main/app/controllers/accounts_controller.rb |
| `app/controllers/well_known/{webfinger,node_info}_controller.rb` | https://github.com/mastodon/mastodon/tree/main/app/controllers/well_known |
| `app/serializers/{webfinger_serializer.rb,node_info/serializer.rb,node_info/discovery_serializer.rb,activitypub/actor_serializer.rb}` | https://github.com/mastodon/mastodon/tree/main/app/serializers |
| `config/initializers/mime_types.rb` | https://github.com/mastodon/mastodon/blob/main/config/initializers/mime_types.rb |
| Historical tags used for version boundaries | `v4.4.0`, `v4.5.0`, `v4.5.8`, `v4.6.0` |
| "Moving signatures to the standard (RFC 9421)?" issue | https://github.com/mastodon/mastodon/issues/29905 |

### Linzer (Mastodon's RFC 9421 library)

| Artefact | URL |
|---|---|
| Repo | https://github.com/nomadium/linzer |
| `lib/linzer/signer.rb` (default label `sig1`; `created`+`keyid` auto-added) | https://github.com/nomadium/linzer/blob/master/lib/linzer/signer.rb |
| `lib/linzer/signature.rb` (`build` rejects multiple signatures without a label) | https://github.com/nomadium/linzer/blob/master/lib/linzer/signature.rb |
| `lib/linzer/verifier.rb` (`no_older_than`, `expired?`) | https://github.com/nomadium/linzer/blob/master/lib/linzer/verifier.rb |
| `lib/linzer/options.rb` (default covered components) | https://github.com/nomadium/linzer/blob/master/lib/linzer/options.rb |
| Version pinned by Mastodon main | `linzer (0.8.1)` + `starry (0.2.0)` (`Gemfile.lock`) |

### Other implementations / trackers referenced

| Artefact | URL |
|---|---|
| Fedify — sending activities, double-knocking (≥1.6.0), `Accept-Signature` negotiation (≥2.1.0), FEP-8b32 | https://fedify.dev/manual/send |
| Are We HS2019 Yet? (HTTP-signature support tracker) | https://arewehs2019yet.vpzom.click/ |
| FediDB feature matrix (RFC 9421, FEP-8b32, FEP-ae0c, NodeInfo) | https://fedidb.com/software/features |
| Activity-Relay (Go) HTTP-message-signature design record **[PROJ]** | https://github.com/thystra/Activity-Relay/blob/master/docs/HTTP-MESSAGE-SIGNATURES.md |
| Activity-Relay FEP-ae0c compatibility record **[PROJ]** | https://github.com/thystra/Activity-Relay/blob/master/docs/FEP-AE0C-COMPATIBILITY.md |
| SocialHub: "RFC 9421 HTTP signatures in 2026" (ecosystem discussion) | https://socialhub.activitypub.rocks/t/rfc-9421-http-signatures-in-2026/8427 |
| SocialHub: "Towards an HTTP signature FEP" | https://socialhub.activitypub.rocks/t/towards-an-http-signature-fep/3896 |
| Owncast fediverse protocol reference (legacy signature example) | https://owncast.online/docs/api/activitypub |
| Mastodon blog: "How to make friends and verify requests" (2018) | https://blog.joinmastodon.org/2018/07/how-to-make-friends-and-verify-requests/ |

### Cloudflare

| Document | URL |
|---|---|
| Workers limits (retrieved 2026-10-27; page dated Oct 12, 2026) | https://developers.cloudflare.com/workers/platform/limits/ |
| Workers errors (incl. 1102) | https://developers.cloudflare.com/workers/observability/errors/ |
| Workers docs index for agents | https://developers.cloudflare.com/workers/llms.txt |

---

## 11. Unverified, ambiguous, or deliberately not claimed

1. **`tag="activitypub"`** — I found **no** RFC, FEP, W3C document, or Mastodon code that defines it. The only source is Activity-Relay's `docs/HTTP-MESSAGE-SIGNATURES.md` **[PROJ]**, and cf-activity-relayap's own `src/crypto/rfc9421.ts` comment ("exactly as specified by the Activity-Relay profile"). Any audit statement that a relay "follows the Fediverse `tag="activitypub"` profile" should be reworded to "follows the Activity-Relay project profile", because no fediverse-wide profile document exists.
2. **Whether a relay's RFC 9421 requirement set actually rejects Mastodon ≥4.7** — I verified Mastodon's *emitted* parameters by reading `Request#perform_rfc9421_signed_request` (no `params:` passed) and Linzer 0.8.1's `Signer.populate_parameters` (adds only `created` and `keyid`). I did **not** run an interop test. The conclusion is a strong source-level inference, not an observation. It should be confirmed empirically before being written up as a defect.
3. **Mastodon 4.4.0 RFC 9421 support** — docs and `FEDERATION.md` disagree in framing (capability behind a feature flag vs. "No"). Source confirms the code existed in 4.4.0 behind `Mastodon::Feature.http_message_signatures_enabled?`. I did not determine the flag's default value or how it was set.
4. **"Only a single signature is supported"** — Mastodon's docs state this; I traced it to Linzer's `Signature.build` raising `"Multiple signatures found but none was selected."` when no label is passed. I did not verify that Mastodon never passes a label in some other code path.
5. **Mastodon relay admin documentation** — I could not find a dedicated relays page on docs.joinmastodon.org (the sidebar has no such entry). Relay behaviour was reconstructed from `app/models/relay.rb`, `Activity::Accept`, `Activity::Announce`, and `ProcessCollectionService`. Admin-UI-level behaviour (e.g. what the "Relays" screen displays, whether Mastodon warns about relay costs) was **not** verified.
6. **`ProcessCollectionService` on `main`** — the file no longer exists at that path on the `main` branch (refactored). The relay/LD-signature logic I quote is from **v4.5.8**. The equivalent code on `main` was not located; semantics are assumed unchanged but not confirmed.
7. **Cloudflare Workers SSRF surface** — I verified the published *limits* page but did **not** retrieve the current `fetch()`/runtime API pages, so I have not confirmed whether Workers now exposes resolved IP addresses or offers a first-party private-IP egress block. AGENTS.md in this repo explicitly warns that Workers API knowledge may be outdated; §8.4 is written to flag this as an open item rather than assert a conclusion.
8. **`nonce` store lifetime guidance** — RFC 9421 gives none. The 10-minute Activity-Relay default is a project choice, not a standard.
9. **The "HTTP Signature Nonces" extension** referenced by draft-cavage-12 Appendix B (`https://web-payments.org/specs/source/http-signature-nonces/`) was **not** retrieved; it may be dead. Do not cite it as defining `nonce` for cavage.
10. **FEP-e2ce status** — `status: DRAFT` in its front matter, `dateReceived: 2024-02-02`, and it is **absent** from both the FINAL and DRAFT indices of the main FEP repository. It also contains unresolved `[TODO]` sections and inline design debate in HTML comments. It must not be used as a conformance target.
11. **`hs2019` semantics** — draft-12's registry entry says SHA-512 with the signature algorithm derived from key metadata. Mastodon implements `hs2019` as **SHA-256 + RSA**. The CG report tells implementers to "assume that means `rsa-sha256`". These three statements are mutually inconsistent; the deployed reality is Mastodon's. I have reported all three rather than picking one.
12. **Rate-limit numbers for federation endpoints** — no specification in this corpus prescribes any. Mastodon's documented limits are REST-API-only. I have not audited Rack Attack / `config/initializers/rate_limits.rb` in the Mastodon source.
