
from pathlib import Path
import requests
import tarfile

DATA_DIR = Path("data")
DATA_DIR.mkdir(exist_ok=True)

url = "https://zenodo.org/records/20435481/files/honey_csv.tar.gz?download=1"
archive_path = DATA_DIR / "honey_csv.tar.gz"

print("Downloading dataset...")

response = requests.get(url, timeout=120)
response.raise_for_status()

archive_path.write_bytes(response.content)

print("Extracting dataset...")

with tarfile.open(archive_path, "r:gz") as archive:
    archive.extractall(DATA_DIR)

print("Dataset downloaded and extracted successfully!")
