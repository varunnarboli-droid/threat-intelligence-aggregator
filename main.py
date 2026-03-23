from datetime import datetime
import json
import requests
import ipaddress


def load_feed():
    with open("feed1.txt", "r") as file:
        data = file.readlines()
    return [line.strip() for line in data]


def load_json_feed(file_path):
    with open(file_path, "r") as file:
        data = json.load(file)
    return data


def load_url_feed(url):
    response = requests.get(url)
    lines = response.text.split("\n")

    clean_data = []

    for line in lines:
        line = line.strip()

        if not line or line.startswith("#"):
            continue

        ioc = line.split()[0]
        clean_data.append(ioc)

    return clean_data


# Load data
feed = load_feed()
json_feed = load_json_feed("feed2.json")
url_feed = load_url_feed("https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt")

feed = feed + json_feed + url_feed

# Remove duplicates
feed = list(set(feed))


# Detect type (with validation)
def detect_type(ioc):
    try:
        ipaddress.ip_address(ioc)
        return "IP"
    except:
        pass

    if ioc.startswith("http"):
        return "URL"
    elif "." in ioc:
        return "DOMAIN"
    else:
        return "UNKNOWN"


# Structured data with metadata
structured_data = []

for item in feed:
    entry = {
        "ioc": item,
        "type": detect_type(item),
        "source": "multiple_feeds",
        "timestamp": str(datetime.now())
    }
    structured_data.append(entry)


# Add simulated feed
extra_feed = ["192.168.1.1", "evil.com"]
all_iocs = feed + extra_feed


# Count occurrences
ioc_count = {}

for ioc in all_iocs:
    if ioc in ioc_count:
        ioc_count[ioc] += 1
    else:
        ioc_count[ioc] = 1


# Risk levels
def get_risk_level(count):
    if count >= 3:
        return "HIGH"
    elif count == 2:
        return "MEDIUM"
    else:
        return "LOW"


# Blocklists
ip_blocklist = []
domain_blocklist = []
url_blocklist = []

for item in structured_data:
    if item["type"] == "IP":
        ip_blocklist.append(item["ioc"])
    elif item["type"] == "DOMAIN":
        domain_blocklist.append(item["ioc"])
    elif item["type"] == "URL":
        url_blocklist.append(item["ioc"])


def save_blocklist(filename, data):
    with open(filename, "w") as file:
        for ioc in data:
            file.write(ioc + "\n")


save_blocklist("ip_blocklist.txt", ip_blocklist)
save_blocklist("domain_blocklist.txt", domain_blocklist)
save_blocklist("url_blocklist.txt", url_blocklist)


# Report
total_iocs = len(ioc_count)

high = 0
medium = 0
low = 0

for count in ioc_count.values():
    if count >= 3:
        high += 1
    elif count == 2:
        medium += 1
    else:
        low += 1


print("\n----- Threat Intelligence Report -----")
print("Total IOCs:", total_iocs)
print("High Risk IOCs:", high)
print("Medium Risk IOCs:", medium)
print("Low Risk IOCs:", low)


# Save report to file
def save_report(filename, total, high, medium, low):
    with open(filename, "w") as f:
        f.write("Threat Intelligence Report\n")
        f.write(f"Total IOCs: {total}\n")
        f.write(f"High Risk: {high}\n")
        f.write(f"Medium Risk: {medium}\n")
        f.write(f"Low Risk: {low}\n")


save_report("report.txt", total_iocs, high, medium, low)