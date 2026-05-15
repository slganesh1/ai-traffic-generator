import os
import subprocess

UERANSIM_PATH = os.environ.get("UERANSIM_PATH", "/usr/local/bin")

def start_gnb(config_file):
    cmd = [os.path.join(UERANSIM_PATH, "nr-gnb"), "-c", config_file]

    print("[UERANSIM] Starting gNB")

    return subprocess.Popen(cmd)