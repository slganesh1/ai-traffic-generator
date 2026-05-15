"""
LDAP (Lightweight Directory Access Protocol) message builder — RFC 4511
Transport: TCP port 389

ASN.1 BER encoding
──────────────────
All LDAP messages are BER-encoded ASN.1 sequences.  This module hand-encodes
the subset needed for subscriber-directory load testing:

  BindRequest        [APPLICATION 0]  0x60
  BindResponse       [APPLICATION 1]  0x61
  UnbindRequest      [APPLICATION 2]  0x42
  SearchRequest      [APPLICATION 3]  0x63
  SearchResultEntry  [APPLICATION 4]  0x64
  SearchResultDone   [APPLICATION 5]  0x65
  ModifyRequest      [APPLICATION 6]  0x66
  ModifyResponse     [APPLICATION 7]  0x67

BER primitive tags used
───────────────────────
  0x01  BOOLEAN
  0x02  INTEGER
  0x04  OCTET STRING
  0x0A  ENUMERATED
  0x30  SEQUENCE (constructed)
  0x31  SET (constructed)
  0x80  [0] CONTEXT PRIMITIVE  — simple auth password in BindRequest
  0xA0  [0] CONTEXT CONSTRUCTED — and-Filter
  0xA1  [1] CONTEXT CONSTRUCTED — or-Filter
  0xA3  [3] CONTEXT CONSTRUCTED — equalityMatch Filter
  0x87  [7] CONTEXT PRIMITIVE   — present Filter
  0xA9  [9] CONTEXT CONSTRUCTED — extensibleMatch

Result codes (RFC 4511 §4.1.9)
──────────────────────────────
  0   success
  1   operationsError
  7   authMethodNotSupported
  8   strongerAuthRequired
  16  noSuchAttribute
  32  noSuchObject
  34  invalidDNSyntax
  48  inappropriateAuthentication
  49  invalidCredentials
  50  insufficientAccessRights
  53  unwillingToPerform
  80  other

LDAPMessage wrapper
───────────────────
  SEQUENCE {
    messageID   INTEGER,
    protocolOp  <application-tagged SEQUENCE/OCTET-STRING>,
    [controls   [0] SEQUENCE OF Control  OPTIONAL]
  }
"""

import struct

# ── Result codes ──────────────────────────────────────────────────────────────
RC_SUCCESS                    = 0
RC_OPERATIONS_ERROR           = 1
RC_AUTH_METHOD_NOT_SUPPORTED  = 7
RC_STRONGER_AUTH_REQUIRED     = 8
RC_NO_SUCH_ATTRIBUTE          = 16
RC_NO_SUCH_OBJECT             = 32
RC_INAPPROPRIATE_AUTH         = 48
RC_INVALID_CREDENTIALS        = 49
RC_INSUFFICIENT_ACCESS        = 50
RC_UNWILLING_TO_PERFORM       = 53
RC_OTHER                      = 80

RC_NAMES = {
    0: "success",
    1: "operationsError",
    7: "authMethodNotSupported",
    8: "strongerAuthRequired",
    16: "noSuchAttribute",
    32: "noSuchObject",
    34: "invalidDNSyntax",
    48: "inappropriateAuthentication",
    49: "invalidCredentials",
    50: "insufficientAccessRights",
    53: "unwillingToPerform",
    80: "other",
}

# ── Search scope ──────────────────────────────────────────────────────────────
SCOPE_BASE        = 0
SCOPE_ONE_LEVEL   = 1
SCOPE_WHOLE_TREE  = 2

# ── Deref aliases ─────────────────────────────────────────────────────────────
DEREF_NEVER     = 0
DEREF_SEARCHING = 1
DEREF_FINDING   = 2
DEREF_ALWAYS    = 3

# ── Modify operation types ────────────────────────────────────────────────────
MOD_ADD     = 0
MOD_DELETE  = 1
MOD_REPLACE = 2

# ── Application tags ──────────────────────────────────────────────────────────
TAG_BIND_REQUEST    = 0x60   # [APPLICATION 0] constructed
TAG_BIND_RESPONSE   = 0x61   # [APPLICATION 1] constructed
TAG_UNBIND_REQUEST  = 0x42   # [APPLICATION 2] primitive
TAG_SEARCH_REQUEST  = 0x63   # [APPLICATION 3] constructed
TAG_SEARCH_ENTRY    = 0x64   # [APPLICATION 4] constructed
TAG_SEARCH_DONE     = 0x65   # [APPLICATION 5] constructed
TAG_MODIFY_REQUEST  = 0x66   # [APPLICATION 6] constructed
TAG_MODIFY_RESPONSE = 0x67   # [APPLICATION 7] constructed
TAG_ADD_REQUEST     = 0x68   # [APPLICATION 8] constructed
TAG_ADD_RESPONSE    = 0x69   # [APPLICATION 9] constructed

# Context / simple-auth tag
TAG_CONTEXT_SIMPLE  = 0x80   # [0] primitive — simple bind password


# ── Low-level BER helpers ──────────────────────────────────────────────────────

def _ber_length(n: int) -> bytes:
    """Encode BER length."""
    if n < 0x80:
        return bytes([n])
    if n < 0x100:
        return bytes([0x81, n])
    if n < 0x10000:
        return bytes([0x82, n >> 8, n & 0xFF])
    return bytes([0x83, (n >> 16) & 0xFF, (n >> 8) & 0xFF, n & 0xFF])


def _tlv(tag: int, value: bytes) -> bytes:
    """Build a BER TLV."""
    # Tags > 1 byte are rare in LDAP; all fit in 1 byte
    return bytes([tag]) + _ber_length(len(value)) + value


def _integer(value: int) -> bytes:
    """BER INTEGER — minimal encoding."""
    if value == 0:
        return _tlv(0x02, b"\x00")
    n = value
    result = []
    while n != 0:
        result.append(n & 0xFF)
        n >>= 8
    result.reverse()
    # If high bit set, prepend 0x00 (positive number)
    if result[0] & 0x80:
        result.insert(0, 0x00)
    return _tlv(0x02, bytes(result))


def _octet_string(value: str | bytes) -> bytes:
    """BER OCTET STRING."""
    if isinstance(value, str):
        value = value.encode("utf-8")
    return _tlv(0x04, value)


def _boolean(value: bool) -> bytes:
    return _tlv(0x01, bytes([0xFF if value else 0x00]))


def _enumerated(value: int) -> bytes:
    return _tlv(0x0A, bytes([value & 0xFF]))


def _sequence(*items: bytes) -> bytes:
    return _tlv(0x30, b"".join(items))


def _set(*items: bytes) -> bytes:
    return _tlv(0x31, b"".join(items))


def _context_primitive(tag_num: int, value: bytes) -> bytes:
    """Context-specific primitive: tag = 0x80 | tag_num."""
    return bytes([0x80 | tag_num]) + _ber_length(len(value)) + value


def _context_constructed(tag_num: int, *items: bytes) -> bytes:
    """Context-specific constructed: tag = 0xA0 | tag_num."""
    body = b"".join(items)
    return bytes([0xA0 | tag_num]) + _ber_length(len(body)) + body


def _application(tag: int, *items: bytes) -> bytes:
    """Build application-tagged constructed type."""
    body = b"".join(items)
    return bytes([tag]) + _ber_length(len(body)) + body


# ── LDAPMessage wrapper ────────────────────────────────────────────────────────

def _message(msg_id: int, protocol_op: bytes) -> bytes:
    """Wrap protocol_op in LDAPMessage SEQUENCE."""
    return _sequence(_integer(msg_id), protocol_op)


# ── Filter builders ────────────────────────────────────────────────────────────

def filter_equality(attr: str, value: str) -> bytes:
    """equalityMatch [3] — AttributeValueAssertion."""
    return _context_constructed(3, _octet_string(attr), _octet_string(value))


def filter_present(attr: str) -> bytes:
    """present [7] — attribute name as OCTET STRING, context-primitive tag 7."""
    encoded = attr.encode("utf-8")
    return bytes([0x87]) + _ber_length(len(encoded)) + encoded


def filter_and(*filters: bytes) -> bytes:
    """and [0] SET OF Filter."""
    return _context_constructed(0, *filters)


def filter_or(*filters: bytes) -> bytes:
    """or [1] SET OF Filter."""
    return _context_constructed(1, *filters)


def filter_not(f: bytes) -> bytes:
    """not [2] Filter."""
    return _context_constructed(2, f)


def filter_substring(attr: str, any_value: str) -> bytes:
    """
    substrings [4] — match *any_value* anywhere in attr.
    SubstringFilter ::= SEQUENCE { type OCTET STRING, substrings SEQUENCE OF { any [1] } }
    """
    substr_seq = _sequence(
        _context_primitive(1, any_value.encode("utf-8"))  # any [1]
    )
    return _context_constructed(4, _octet_string(attr), substr_seq)


# ── LDAP operations ────────────────────────────────────────────────────────────

def bind_request_simple(msg_id: int, dn: str, password: str) -> bytes:
    """
    BindRequest [APPLICATION 0]:
      version (INTEGER 3), name (LDAPDN), authentication simple [0].
    """
    auth = _context_primitive(0, password.encode("utf-8"))
    op   = _application(TAG_BIND_REQUEST,
                        _integer(3),
                        _octet_string(dn),
                        auth)
    return _message(msg_id, op)


def bind_request_anonymous(msg_id: int) -> bytes:
    """Anonymous Bind (DN="", password="")."""
    return bind_request_simple(msg_id, "", "")


def unbind_request(msg_id: int) -> bytes:
    """
    UnbindRequest [APPLICATION 2] — primitive, no value.
    Per RFC 4511: UnbindRequest ::= [APPLICATION 2] NULL
    """
    return _message(msg_id,
                    bytes([TAG_UNBIND_REQUEST]) + _ber_length(0))


def search_request(
    msg_id:       int,
    base_dn:      str,
    filter_bytes: bytes,
    scope:        int   = SCOPE_WHOLE_TREE,
    deref:        int   = DEREF_NEVER,
    size_limit:   int   = 0,
    time_limit:   int   = 0,
    types_only:   bool  = False,
    attributes:   list[str] = None,
) -> bytes:
    """
    SearchRequest [APPLICATION 3].
    attributes=None or [] means return all attributes.
    """
    attr_list = _sequence(
        *[_octet_string(a) for a in (attributes or [])]
    )
    op = _application(
        TAG_SEARCH_REQUEST,
        _octet_string(base_dn),
        _enumerated(scope),
        _enumerated(deref),
        _integer(size_limit),
        _integer(time_limit),
        _boolean(types_only),
        filter_bytes,
        attr_list,
    )
    return _message(msg_id, op)


def modify_request(
    msg_id: int,
    dn:     str,
    mods:   list[tuple[int, str, list[str]]],
) -> bytes:
    """
    ModifyRequest [APPLICATION 6].
    mods: list of (operation, attr_type, [values]).
    operation: MOD_ADD=0, MOD_DELETE=1, MOD_REPLACE=2.
    """
    mod_list = []
    for op_code, attr, values in mods:
        vals = _set(*[_octet_string(v) for v in values])
        mod  = _sequence(
            _enumerated(op_code),
            _sequence(_octet_string(attr), vals),
        )
        mod_list.append(mod)
    op = _application(TAG_MODIFY_REQUEST,
                      _octet_string(dn),
                      _sequence(*mod_list))
    return _message(msg_id, op)


# ── Response parser ────────────────────────────────────────────────────────────

def _read_length(data: bytes, pos: int) -> tuple[int, int]:
    """Read BER length at pos. Returns (length, new_pos)."""
    if pos >= len(data):
        return 0, pos
    b = data[pos]
    if b < 0x80:
        return b, pos + 1
    num_bytes = b & 0x7F
    if pos + num_bytes >= len(data):
        return 0, pos + 1 + num_bytes
    n = 0
    for i in range(num_bytes):
        n = (n << 8) | data[pos + 1 + i]
    return n, pos + 1 + num_bytes


def _read_tlv(data: bytes, pos: int) -> tuple[int, bytes, int]:
    """Read one TLV. Returns (tag, value_bytes, new_pos)."""
    if pos >= len(data):
        return 0, b"", pos
    tag = data[pos]
    length, pos = _read_length(data, pos + 1)
    value = data[pos: pos + length]
    return tag, value, pos + length


def parse_message(data: bytes) -> dict:
    """
    Parse one LDAP message from bytes.

    Returns:
      msg_id        : message ID
      tag           : protocol-op application tag
      op_name       : human-readable operation name
      result_code   : integer (or None if not a response)
      result_name   : human-readable result
      matched_dn    : matched DN string (from LDAPResult)
      error_message : diagnostic message (from LDAPResult)
      entries       : list of {dn, attrs} dicts (from SearchResultEntry)
      raw_op        : raw bytes of the protocol-op value
    """
    _OP_NAMES = {
        0x60: "BindRequest",    0x61: "BindResponse",
        0x42: "UnbindRequest",
        0x63: "SearchRequest",  0x64: "SearchResultEntry",
        0x65: "SearchResultDone",
        0x66: "ModifyRequest",  0x67: "ModifyResponse",
        0x68: "AddRequest",     0x69: "AddResponse",
        0x6A: "DelRequest",     0x6B: "DelResponse",
    }

    result = {
        "msg_id":        None,
        "tag":           None,
        "op_name":       "",
        "result_code":   None,
        "result_name":   "",
        "matched_dn":    "",
        "error_message": "",
        "entries":       [],
        "raw_op":        b"",
    }

    # Top-level SEQUENCE
    if not data or data[0] != 0x30:
        return result
    seq_len, pos = _read_length(data, 1)
    end = pos + seq_len

    # messageID
    tag, val, pos = _read_tlv(data, pos)
    if tag == 0x02 and val:
        result["msg_id"] = int.from_bytes(val, "big")

    # protocolOp
    if pos >= end:
        return result
    op_tag = data[pos]
    op_len, pos = _read_length(data, pos + 1)
    op_val  = data[pos: pos + op_len]
    result["tag"]     = op_tag
    result["op_name"] = _OP_NAMES.get(op_tag, f"0x{op_tag:02X}")
    result["raw_op"]  = op_val

    # Parse LDAPResult (present in Bind/Search/Modify responses)
    if op_tag in (0x61, 0x65, 0x67, 0x69, 0x6B):
        _parse_ldap_result(op_val, result)
    elif op_tag == 0x64:   # SearchResultEntry
        _parse_search_entry(op_val, result)

    return result


def _parse_ldap_result(data: bytes, result: dict) -> None:
    """Parse resultCode + matchedDN + diagnosticMessage from LDAPResult."""
    pos = 0
    # resultCode ENUMERATED
    tag, val, pos = _read_tlv(data, pos)
    if tag == 0x0A and val:
        rc = val[0]
        result["result_code"] = rc
        result["result_name"] = RC_NAMES.get(rc, f"rc={rc}")
    # matchedDN OCTET STRING
    tag, val, pos = _read_tlv(data, pos)
    if tag == 0x04:
        result["matched_dn"] = val.decode("utf-8", errors="replace")
    # diagnosticMessage OCTET STRING
    tag, val, pos = _read_tlv(data, pos)
    if tag == 0x04:
        result["error_message"] = val.decode("utf-8", errors="replace")


def _parse_search_entry(data: bytes, result: dict) -> None:
    """Parse objectName + attributes from SearchResultEntry."""
    pos   = 0
    entry = {"dn": "", "attrs": {}}

    # objectName (LDAPDN)
    tag, val, pos = _read_tlv(data, pos)
    if tag == 0x04:
        entry["dn"] = val.decode("utf-8", errors="replace")

    # PartialAttributeList SEQUENCE
    tag, seq_val, pos = _read_tlv(data, pos)
    if tag == 0x30:
        attr_pos = 0
        while attr_pos < len(seq_val):
            a_tag, a_val, attr_pos = _read_tlv(seq_val, attr_pos)
            if a_tag != 0x30:
                continue
            # type OCTET STRING + vals SET
            t_tag, t_val, inner = _read_tlv(a_val, 0)
            v_tag, v_val, inner = _read_tlv(a_val, inner)
            attr_name = t_val.decode("utf-8", errors="replace") if t_tag == 0x04 else ""
            values    = []
            if v_tag == 0x31:
                vp = 0
                while vp < len(v_val):
                    vv_tag, vv_val, vp = _read_tlv(v_val, vp)
                    if vv_tag == 0x04:
                        values.append(vv_val.decode("utf-8", errors="replace"))
            if attr_name:
                entry["attrs"][attr_name] = values

    result["entries"].append(entry)


def parse_stream(data: bytes) -> list[dict]:
    """
    Parse multiple consecutive LDAP messages from a TCP stream buffer.
    Returns list of parsed message dicts.
    """
    messages = []
    pos = 0
    while pos < len(data):
        if data[pos] != 0x30:
            break
        msg_len, after_len = _read_length(data, pos + 1)
        end = after_len + msg_len
        if end > len(data):
            break
        messages.append(parse_message(data[pos:end]))
        pos = end
    return messages
