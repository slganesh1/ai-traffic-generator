import struct
import time


def write_pcap(packets: list, filename: str):
    """Write orchestrator capture buffer to a valid pcap file."""
    pcap_magic = 0xA1B2C3D4
    link_null = 101

    with open(filename, "wb") as f:
        f.write(struct.pack(
            "<IHHiIII",
            pcap_magic,
            2,
            4,
            0,
            0,
            65535,
            link_null,
        ))

        for packet in packets:
            raw = bytes.fromhex(packet["hex"])
            ts = time.time()
            sec = int(ts)
            usec = int((ts % 1) * 1_000_000)
            f.write(struct.pack("<IIII", sec, usec, len(raw), len(raw)))
            f.write(raw)

    print(f"Written {len(packets)} packets -> {filename}")

