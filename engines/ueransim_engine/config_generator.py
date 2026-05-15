import yaml
import os

def generate_ue_config(imsi: str, output_file: str, gnb_ip: str = "127.0.0.1",
                        mcc: str = "001", mnc: str = "01") -> str:
    config = {
        "supi": f"imsi-{imsi}",
        "mcc": mcc,
        "mnc": mnc,
        "key": "465B5CE8B199B49FAA5F0A2EE238A6BC",
        "op": "E8ED289DEBA952E4283B54E88E6183CA",
        "opType": "OPC",
        "amf": "8000",
        "imei": "356938035643803",
        "imeiSv": "4370816125816151",
        "gnbSearchList": [gnb_ip],
        "uacAic": {"mps": False, "mcs": False},
        "uacAcc": {"normalClass": 0, "class11": False, "class12": False, "class13": False, "class14": False, "class15": False},
        "sessions": [{"type": "IPv4", "apn": "internet", "slice": {"sst": 1, "sd": "0x010203"}}],
        "configured-nssai": [{"sst": 1, "sd": "0x010203"}],
        "default-nssai": [{"sst": 1, "sd": "0x010203"}],
        "integrity": {"IA1": True, "IA2": True, "IA3": True},
        "ciphering": {"EA1": True, "EA2": True, "EA3": True},
        "integrityMaxRate": {"uplink": "full", "downlink": "full"},
    }

    os.makedirs(os.path.dirname(output_file), exist_ok=True)
    with open(output_file, "w") as f:
        yaml.dump(config, f, default_flow_style=False)

    return output_file
