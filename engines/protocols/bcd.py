"""
3GPP BCD / TBCD encoding utilities.

References:
  3GPP TS 24.008 - Mobile Radio Interface Layer 3 (IMSI/MSISDN encoding)
  3GPP TS 29.274 - GTPv2-C (IMSI IE, MSISDN IE, MEI IE)
"""


def encode_tbcd(digits: str) -> bytes:
    """
    TBCD (Telephony Binary Coded Decimal):
      - lower nibble = first digit of pair
      - upper nibble = second digit of pair
      - if odd number of digits, pad with 0xF in the upper nibble of the last byte

    Example: "12345" → [0x21, 0x43, 0xF5]
    """
    if len(digits) % 2:
        digits = digits + 'F'
    result = bytearray()
    for i in range(0, len(digits), 2):
        lo = int(digits[i],   16) if digits[i]   != 'F' else 0xF
        hi = int(digits[i+1], 16) if digits[i+1] != 'F' else 0xF
        result.append((hi << 4) | lo)
    return bytes(result)


def encode_imsi(imsi: str) -> bytes:
    """
    Encode IMSI as TBCD per 3GPP TS 29.274 §8.3.
    Standard 15-digit IMSI → 8 bytes (padded to 16 nibbles with 0xF).
    """
    if len(imsi) > 15:
        imsi = imsi[:15]
    return encode_tbcd(imsi)  # 15 digits → 8 bytes with trailing 0xF pad


def encode_msisdn(msisdn: str) -> bytes:
    """
    Encode MSISDN with leading TON/NPI byte per 3GPP TS 29.274 §8.11.
      Byte 0: 0x91 = TON international (001), NPI ISDN E.164 (0001)
      Bytes 1-N: TBCD-encoded digits
    Strip leading '+' if present.
    """
    msisdn = msisdn.lstrip('+')
    return bytes([0x91]) + encode_tbcd(msisdn)


def encode_imeisv(imeisv: str) -> bytes:
    """
    Encode IMEI-SV (16 digits) as TBCD per 3GPP TS 29.274 §8.10.
    Result: 8 bytes (no padding needed — 16 digits fit exactly).
    """
    imeisv = imeisv[:16].zfill(16)
    return encode_tbcd(imeisv)


def encode_apn(apn: str) -> bytes:
    """
    Encode APN as 3GPP label encoding per 3GPP TS 23.003 §9.1.
    Format: length-prefixed DNS-style labels.

    'internet.mnc001.mcc001.gprs'
    → 0x08 'internet' 0x06 'mnc001' 0x06 'mcc001' 0x04 'gprs'

    Note: GTPv2 APN IE does NOT include a trailing null byte (unlike DNS).
    """
    if not apn:
        return b'\x00'
    result = bytearray()
    for label in apn.strip('.').split('.'):
        enc = label.encode('ascii')
        result.append(len(enc))
        result.extend(enc)
    return bytes(result)


def encode_mcc_mnc(mcc: str, mnc: str) -> bytes:
    """
    Encode MCC + MNC into 3 bytes per 3GPP TS 24.008 §10.5.1.3.

    Byte 0: MCC digit 2 [7:4] | MCC digit 1 [3:0]
    Byte 1: MNC digit 3 [7:4] | MCC digit 3 [3:0]   (0xF if 2-digit MNC)
    Byte 2: MNC digit 2 [7:4] | MNC digit 1 [3:0]
    """
    mcc = mcc.zfill(3)
    mnc = str(mnc)

    b0 = (int(mcc[1]) << 4) | int(mcc[0])
    if len(mnc) == 2:
        b1 = (0xF << 4) | int(mcc[2])
        b2 = (int(mnc[1]) << 4) | int(mnc[0])
    else:
        mnc = mnc.zfill(3)
        b1 = (int(mnc[2]) << 4) | int(mcc[2])
        b2 = (int(mnc[1]) << 4) | int(mnc[0])

    return bytes([b0, b1, b2])
