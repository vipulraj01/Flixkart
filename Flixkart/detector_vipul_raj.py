import sys, csv, json, re

if len(sys.argv) < 2:
    print("usage: python3 detector_vipul_raj.py iscp_pii_dataset.csv")
    sys.exit(1)

x_inp = sys.argv[1]
x_out = "redacted_output_vipul_raj.csv"

def mphone(s):
    if not s:
        return None
    t = re.sub(r"\D", "", str(s))
    if len(t) >= 10:
        v = t[-10:]
        return v[:2] + "X"*6 + v[-2:]
    return None

def maadhar(s):
    if not s:
        return None
    t = re.sub(r"\D", "", str(s))
    if len(t) >= 12:
        v = t[-12:]
        return v[:4] + "X"*4 + v[-4:]
    return None

def mpass(s):
    if not s:
        return None
    s = str(s).strip()
    if re.match(r"^[A-Za-z]\d{7}$", s):
        return s[0] + "X"*5 + s[-1]
    return None

def mupi(s):
    if not s or "@" not in str(s):
        return None
    left,right = str(s).split("@",1)
    if len(left) <= 2:
        lm = left[0] + "X"*(max(1,len(left)-1))
    else:
        lm = left[:2] + "X"*(len(left)-2)
    return lm + "@" + right

def memail(s):
    if not s:
        return None
    s = str(s).strip()
    mo = re.match(r"([^@]+)@(.+)", s)
    if not mo:
        return None
    local, dom = mo.groups()
    if len(local) <= 2:
        lm = local[0] + "X"*(max(1,len(local)-1))
    else:
        lm = local[:2] + "X"*(len(local)-2)
    return lm + "@" + dom

def mname(s):
    if not s:
        return None
    s = str(s).strip()
    parts = re.split(r"\s+", s)
    if len(parts) >= 2:
        a = parts[0]
        b = parts[-1]
        am = a[0] + "X"*(max(1,len(a)-1))
        bm = b[0] + "X"*(max(1,len(b)-1))
        return am + " " + bm
    return None

def mip(s):
    if not s:
        return None
    s = str(s).strip()
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", s):
        p = s.split(".")
        return p[0] + ".X.X." + p[-1]
    return None

def mdev(s):
    if not s:
        return None
    s = str(s).strip()
    if len(s) <= 4:
        return "X"*len(s)
    return s[:2] + "X"*(len(s)-4) + s[-2:]

def standalone_check(d):
    one = False
    ph = d.get("phone") or d.get("contact") or d.get("mobile") or ""
    if re.search(r"\d", str(ph)):
        nn = re.sub(r"\D", "", str(ph))
        if len(nn) >= 10:
            one = True
    aad = d.get("aadhar","")
    if re.sub(r"\D","", str(aad)) and len(re.sub(r"\D","", str(aad))) >= 12:
        one = True
    pas = d.get("passport","")
    if pas and re.match(r"^[A-Za-z]\d{7}$", str(pas)):
        one = True
    up = d.get("upi_id","")
    if up and "@" in str(up):
        one = True
    return one

def find_B_things(d):
    found = []
    name = d.get("name") or ((d.get("first_name","") + " " + d.get("last_name","")).strip())
    if name and len(str(name).split()) >= 2:
        found.append("name")
    email = d.get("email","")
    if email and re.match(r"[^@]+@[^@]+\.[^@]+", str(email)):
        found.append("email")
    addr = d.get("address","")
    city = d.get("city","")
    pin = d.get("pin_code","") or d.get("pin","") or d.get("pincode","")
    if addr and city and pin:
        found.append("address")
    ip = d.get("ip_address","")
    dev = d.get("device_id","")
    if ip:
        found.append("ip")
    if dev:
        found.append("device")
    return set(found)

def redact(d):
    r = dict(d)
    if r.get("phone"):
        mm = mphone(r.get("phone"))
        if mm:
            r["phone"] = mm
        else:
            r["phone"] = "[REDACTED_PII]"
    if r.get("contact"):
        mm = mphone(r.get("contact"))
        if mm:
            r["contact"] = mm
        else:
            r["contact"] = "[REDACTED_PII]"
    if r.get("aadhar"):
        mm = maadhar(r.get("aadhar"))
        if mm:
            r["aadhar"] = mm
        else:
            r["aadhar"] = "[REDACTED_PII]"
    if r.get("passport"):
        mm = mpass(r.get("passport"))
        if mm:
            r["passport"] = mm
        else:
            r["passport"] = "[REDACTED_PII]"
    if r.get("upi_id"):
        mm = mupi(r.get("upi_id"))
        if mm:
            r["upi_id"] = mm
        else:
            r["upi_id"] = "[REDACTED_PII]"
    if r.get("email"):
        mm = memail(r.get("email"))
        if mm:
            r["email"] = mm
        else:
            r["email"] = "[REDACTED_PII]"
    if r.get("name"):
        mm = mname(r.get("name"))
        if mm:
            r["name"] = mm
        else:
            r["name"] = "[REDACTED_PII]"
    fn = r.get("first_name","") or ""
    ln = r.get("last_name","") or ""
    if fn and ln:
        r["first_name"] = fn[0] + "X"*(max(1,len(fn)-1))
        r["last_name"] = ln[0] + "X"*(max(1,len(ln)-1))
    if r.get("address"):
        r["address"] = "[REDACTED_PII]"
    if r.get("ip_address"):
        mm = mip(r.get("ip_address"))
        if mm:
            r["ip_address"] = mm
        else:
            r["ip_address"] = "[REDACTED_PII]"
    if r.get("device_id"):
        mm = mdev(r.get("device_id"))
        if mm:
            r["device_id"] = mm
        else:
            r["device_id"] = "[REDACTED_PII]"
    return r

with open(x_inp, newline="", encoding="utf-8") as fi, open(x_out, "w", newline="", encoding="utf-8") as fo:
    rd = csv.DictReader(fi)
    w = csv.writer(fo)
    w.writerow(["record_id","redacted_data_json","is_pii"])
    for row in rd:
        rid = row.get("record_id") or row.get("id") or ""
        raw = row.get("Data_json") or row.get("data_json") or row.get("data") or "{}"
        try:
            jdata = json.loads(raw)
        except:
            try:
                jdata = json.loads(raw.replace("'", '"'))
            except:
                jdata = {}
        s = standalone_check(jdata)
        b = find_B_things(jdata)
        flag = False
        if s:
            flag = True
        elif len(b) >= 2:
            flag = True
        red = jdata.copy()
        if flag:
            red = redact(jdata)
        w.writerow([rid, json.dumps(red, ensure_ascii=False), str(flag)])
print("done", x_out)