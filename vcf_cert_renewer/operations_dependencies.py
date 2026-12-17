"""Opt-in local Operations diagnostic. Parses bytes without Java deserialization."""
import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
from uuid import UUID

PRODUCT = "9.1.2.0"
BUILD = 25946717
ROOT = "com.vmware.statsplatform.persistence.certificate.CertificateData"
REFERENCE = "com.vmware.vcops.platform.api.model.certificate.CertificateTrustObject"
FP = re.compile(r"[0-9a-f]{64}")
TYPES = {"CERTIFICATE_AUTHORITY", "ADAPTER_INSTANCE", "LDAP", "SMTP", "SSO",
         "VIDM", "VIDB", "VCOPS", "CSP", "REST", "MPB"}
CLASSES = {ROOT, REFERENCE, REFERENCE+"$CertificateTrustObjectType", "java.lang.Enum",
           "java.util.ArrayList", "java.lang.Boolean",
           "com.vmware.statsplatform.persistence.globaldata.AbstractGlobalData"}
PINS = {
    "persistence": "9fafd87a6f6731fceaf41cdb2bf6f7b993621d68733134834f6ca7a8c2c99eeb",
    "vcops-platform": "1f5f4b9cb3f7b385eec0a7aad6d156981fcef12e5754a3447d1eafc5b59350c9",
}


class Stream:
    """Small, bounded reader for the pinned CertificateData serialization."""
    def __init__(self, data):
        if not data.startswith(bytes.fromhex("aced0005")) or len(data) > 65536:
            raise ValueError("SERIALIZATION_HEADER")
        self.data, self.offset, self.handles = data, 4, []

    def take(self, n):
        if not 0 <= n <= len(self.data)-self.offset:
            raise ValueError("TRUNCATED_SERIALIZATION")
        value = self.data[self.offset:self.offset+n]
        self.offset += n
        return value

    def number(self, n):
        return int.from_bytes(self.take(n), "big")

    def string(self):
        return self.take(self.number(2)).decode("ascii")

    def remember(self, value):
        if len(self.handles) >= 512:
            raise ValueError("TOO_MANY_HANDLES")
        self.handles.append(value)
        return value

    def require(self, tag):
        if self.number(1) != tag:
            raise ValueError("UNEXPECTED_SERIALIZATION_TAG")

    def read(self, level=0):
        if level > 24:
            raise ValueError("SERIALIZATION_DEPTH")
        child = level + 1
        tag = self.number(1)
        if tag == 0x70:
            return None
        if tag == 0x71:
            index = self.number(4) - 0x7e0000
            if not 0 <= index < len(self.handles):
                raise ValueError("INVALID_HANDLE")
            return self.handles[index]
        if tag == 0x74:
            return self.remember(self.string())
        if tag == 0x72:
            name = self.string()
            if name not in CLASSES:
                raise ValueError("UNSUPPORTED_CLASS")
            self.take(8)
            descriptor = self.remember(dict(name=name, flags=self.number(1), fields=[]))
            for _ in range(self.number(2)):
                kind, field = chr(self.number(1)), self.string()
                if kind == "L":
                    if not isinstance(self.read(child), str):
                        raise ValueError("INVALID_FIELD_TYPE")
                elif kind not in {"I","J","Z"}:
                    raise ValueError("UNSUPPORTED_FIELD")
                descriptor["fields"].append((kind,field))
            self.require(0x78)
            descriptor["parent"] = self.read(child)
            return descriptor
        if tag not in {0x73, 0x7e}:
            raise ValueError("UNSUPPORTED_SERIALIZATION")
        descriptor = self.read(child)
        obj = self.remember({"class": descriptor["name"]})
        if tag == 0x7e:
            if descriptor["name"] != REFERENCE+"$CertificateTrustObjectType":
                raise ValueError("UNSUPPORTED_ENUM")
            obj["enum"] = self.read(child)
            return obj
        ancestors = []
        cursor = descriptor
        while cursor is not None:
            if len(ancestors) == 8:
                raise ValueError("CLASS_HIERARCHY")
            ancestors.append(cursor)
            cursor = cursor["parent"]
        for item in reversed(ancestors):
            for kind, field in item["fields"]:
                if field in obj:
                    raise ValueError("DUPLICATE_FIELD")
                obj[field] = self.read(child) if kind == "L" else self.number({"I":4,"J":8,"Z":1}[kind])
            if item["flags"] == 3 and item["name"] == "java.util.ArrayList":
                self.require(0x77)
                self.require(4)
                size = self.number(4)
                if size != obj.get("size") or size > 100:
                    raise ValueError("LIST_SIZE")
                obj["items"] = [self.read(child) for _ in range(size)]
                self.require(0x78)
            elif item["flags"] != 2:
                raise ValueError("UNSUPPORTED_CLASS_FLAGS")
        return obj


def references(blob, fingerprint):
    stream = Stream(blob)
    root = stream.read()
    fields = {"class","version","certificateString","certificateTrustObjects","enforceDateValidation",
              "enforceHostnameVerification","known","thumbprint"}
    if (stream.offset != len(blob) or root.get("class") != ROOT or set(root) != fields
            or root["thumbprint"] != fingerprint):
        raise ValueError("UNEXPECTED_CERTIFICATE_SCHEMA")
    collection = root["certificateTrustObjects"]
    if collection is None:
        return []
    if collection.get("class") != "java.util.ArrayList" or "items" not in collection:
        raise ValueError("UNEXPECTED_REFERENCE_LIST")
    result = []
    for obj in collection["items"]:
        kind, ident = obj["type"]["enum"], obj["id"]
        if obj["class"] != REFERENCE or kind not in TYPES or not isinstance(ident,str) or not re.fullmatch(r"[ -~]{1,256}",ident):
            raise ValueError("INVALID_REFERENCE")
        result.append(dict(type=kind,id=ident))
    return sorted(result,key=lambda r:(r["type"],r["id"]))


def appliance(root=Path("/usr/lib/vmware-vcops")):
    version = (root/"user/conf/lastbuildversion.txt").read_text().strip()
    if version != "VMware vCenter Operations Manager 9.1.2.0 Build 25946716":
        raise ValueError("UNSUPPORTED_APPLIANCE_VERSION")
    for jar, expected in PINS.items():
        with (root/f"common/lib/{jar}-1.0-SNAPSHOT.jar").open("rb") as stream:
            actual = sha256()
            for chunk in iter(lambda:stream.read(1024*1024),b""):
                actual.update(chunk)
        if actual.hexdigest() != expected:
            raise ValueError("UNSUPPORTED_APPLIANCE_BUILD")


# The database session returns one bounded JSON value. No secrets are selected.
SQL = r"""
BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL statement_timeout='5s';
SET LOCAL lock_timeout='1s';
SELECT json_build_object(
 'schema',(SELECT json_object_agg(table_name||'.'||column_name,data_type)
 FROM information_schema.columns WHERE table_schema='public' AND (table_name,column_name) IN
 (('kv_certificate','key'),('kv_certificate','col__kv_blobvalue'),('kv_certificate','col__kv_valuetype'),
  ('adapter','adapter_id'),('adapter','certificate_ids'),('resource','resource_id'),
  ('resource','resource_name'),('vm_locker_certificate','sha256'),('vm_locker_certificate','vmid'))),
 'blob',(SELECT encode(CASE WHEN octet_length(col__kv_blobvalue)<=65536 AND col__kv_valuetype='BLOB'
                           THEN col__kv_blobvalue END,'hex')
         FROM public.kv_certificate WHERE key='Certificate.'||:'fp'),
 'adapters',(SELECT json_agg(a) FROM
    (SELECT a.adapter_id AS id,left(r.resource_name,256) AS name,
            CASE WHEN length(a.certificate_ids)<=8192 THEN a.certificate_ids END AS ids,
            coalesce(length(a.certificate_ids)>8192,false) AS oversized
       FROM public.adapter a LEFT JOIN public.resource r ON r.resource_id=a.adapter_id LIMIT 501) a),
 'locker',(SELECT coalesce(json_agg(vmid),'[]') FROM
    (SELECT vmid FROM public.vm_locker_certificate WHERE lower(sha256)=:'fp' LIMIT 101) l),
 'observed_at',transaction_timestamp());
ROLLBACK;
"""
SCHEMA = {"kv_certificate.key":"text","kv_certificate.col__kv_blobvalue":"bytea",
          "kv_certificate.col__kv_valuetype":"text","adapter.adapter_id":"uuid",
          "adapter.certificate_ids":"text","resource.resource_id":"uuid","resource.resource_name":"character varying",
          "vm_locker_certificate.sha256":"character varying","vm_locker_certificate.vmid":"character varying"}


CONSUMER_TABLES = (
    "kv_auth","kv_integrationinfo","kv_notificationplugin","kv_mpbuilder",
    "kv_systemconfiguration","kv_vidb_auth_sources","kv_sso_current_idp_config",
    "kv_vcf_certificate_authorities","kv_sso_current_component_config",
    "kv_sso_current_vidb_oauth_apps","kv_vidb_identity_providers",
    "kv_vcf_certificate_manage_data","kv_vcf_certificate_root_ca_registry",
)
checks = " UNION ALL ".join(
    f"SELECT 1 FROM public.{table} WHERE strpos(lower(coalesce(key,'') || "
    "coalesce(col__kv_strvalue,'') || encode(coalesce(col__kv_blobvalue,decode('','hex')),'escape')), "
    ":'fp') > 0" for table in CONSUMER_TABLES
)
SQL = SQL.replace(" 'observed_at'", " 'other_matches',(SELECT count(*) FROM ("+checks+") matches),\n 'observed_at'")


def read_database(fp):
    result = subprocess.run(
        ["/usr/bin/sudo","-n","-u","postgres","/usr/bin/psql","-X","-w","-h","/tmp",
         "-p","5433","-d","vcopsdb","-Atq","-v","ON_ERROR_STOP=1","-v","fp="+fp],
        input=SQL,text=True,capture_output=True,check=True,timeout=12,
        env={"PATH":"/usr/bin:/bin","PGCONNECT_TIMEOUT":"3"})
    if len(result.stdout)>5_000_000:
        raise ValueError("DATABASE_OUTPUT_LIMIT")
    return json.loads(result.stdout)


def inspect(snapshot, fp, appliance_name):
    if snapshot["schema"] != SCHEMA or not snapshot["blob"]:
        raise ValueError("DATABASE_SCHEMA_UNSUPPORTED")
    refs = references(bytes.fromhex(snapshot["blob"]),fp)
    adapters, locker = snapshot["adapters"], snapshot["locker"]
    if not adapters or len(adapters)>500 or len(locker)>100:
        raise ValueError("ADAPTER_INVENTORY_INCOMPLETE")
    aliases = {str(UUID(value)) for value in locker}
    associated = []
    seen = set()
    for item in adapters:
        ident = str(UUID(item["id"]))
        if ident in seen or item["oversized"] or not item["name"]:
            raise ValueError("INVALID_ADAPTER_ROW")
        seen.add(ident)
        ids = json.loads(item["ids"]) if item["ids"] else []
        if not isinstance(ids,list) or not all(isinstance(value,str) and
                (FP.fullmatch(value.lower()) or re.fullmatch(r"[a-fA-F0-9-]{36}",value)) for value in ids):
            raise ValueError("INVALID_ADAPTER_CERTIFICATES")
        normalized = [value.lower() for value in ids]
        if fp in normalized or aliases.intersection(normalized):
            associated.append(dict(id=ident,name=item["name"],fingerprints=normalized))
    adapter_refs = {r["id"] for r in refs if r["type"]=="ADAPTER_INSTANCE"}
    consistent = adapter_refs == {a["id"] for a in associated} and len(
        {(r["type"],r["id"]) for r in refs}) == len(refs)
    other = snapshot["other_matches"] + sum(r["type"]!="ADAPTER_INSTANCE" and
                r!={"type":"CERTIFICATE_AUTHORITY","id":fp} for r in refs)
    classification = ("INCONSISTENT" if not consistent else "CONSUMERS" if other or associated else
                      "SELF_REFERENCE" if refs==[{"type":"CERTIFICATE_AUTHORITY","id":fp}] else "NONE")
    return dict(schema=2,product=PRODUCT,build=BUILD,appliance=appliance_name,fingerprint=fp,
                references=refs,adapters=associated,adapter_count=len(associated),
                other_consumers=other,classification=classification,observed_at=snapshot["observed_at"])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--allow-local-read", action="store_true", required=True)
    parser.add_argument("fingerprint")
    args = parser.parse_args(argv)
    try:
        if not FP.fullmatch(args.fingerprint):
            raise ValueError("INVALID_FINGERPRINT")
        appliance()
        result = inspect(read_database(args.fingerprint),args.fingerprint,socket.getfqdn().lower())
        print(json.dumps(result,sort_keys=True))
    except (OSError,ValueError,TypeError,KeyError,AttributeError,UnicodeError,subprocess.SubprocessError):
        print("OPERATIONS_DEPENDENCY_DIAGNOSTIC_UNAVAILABLE",file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
