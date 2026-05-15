import subprocess
import os

UERANSIM_PATH = os.environ.get("UERANSIM_PATH", "/root/UERANSIM/build")

def start_ue(config_file: str) -> subprocess.Popen:
    nr_ue = os.path.join(UERANSIM_PATH, "nr-ue")
    if not os.path.exists(nr_ue):
        raise FileNotFoundError(f"UERANSIM nr-ue not found at {nr_ue}. Set UERANSIM_PATH env var.")
    cmd = [nr_ue, "-c", config_file]
    return subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

def start_gnb(config_file: str) -> subprocess.Popen:
    nr_gnb = os.path.join(UERANSIM_PATH, "nr-gnb")
    if not os.path.exists(nr_gnb):
        raise FileNotFoundError(f"UERANSIM nr-gnb not found at {nr_gnb}.")
    cmd = [nr_gnb, "-c", config_file]
    return subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
