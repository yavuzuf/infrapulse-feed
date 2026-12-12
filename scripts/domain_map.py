"""Maps a CVE (description + affected product text) to one of the 14 InfraOps domains."""
import re

# (domain, sub tag, keywords). First match wins, so more specific domains come first.
DOMAIN_RULES = [
    ("Containers", "Kubernetes / Containers",
     ["kubernetes", "kubelet", "kubectl", "docker", "containerd", "runc", "podman", "openshift", "helm", "istio", "cri-o"]),
    ("Databases", "Databases",
     ["postgresql", "mysql", "mariadb", "mongodb", "redis", "oracle database", "sap hana", "sql server",
      "cassandra", "elasticsearch", "couchdb", "influxdb", "clickhouse"]),
    ("Backup/DR", "Backup / DR",
     ["veeam", "commvault", "rubrik", "cohesity", "veritas", "netbackup", "acronis", "bacula", "avamar"]),
    ("Observability", "Observability",
     ["grafana", "prometheus", "opentelemetry", "splunk", "datadog", "zabbix", "nagios", "kibana", "new relic"]),
    ("Automation/IaC", "Automation / IaC",
     ["ansible", "terraform", "opentofu", "jenkins", "gitlab", "puppet", "saltstack", "argo cd", "argocd", "github actions"]),
    ("AI", "AI Infrastructure",
     ["pytorch", "tensorflow", "langchain", "ollama", "llama", "mlflow", "ray serve", "vllm", "hugging face", "model context protocol"]),
    ("Networking", "Networking",
     ["cisco", "juniper", "fortinet", "fortigate", "fortios", "palo alto", "pan-os", "big-ip", "arista", "mikrotik",
      "router", "firewall", "vpn", "bgp", "sd-wan"]),
    ("Storage", "Storage & SAN",
     ["netapp", "ontap", "pure storage", "ceph", "minio", "glusterfs", "dell emc", "powerstore", "hitachi vantara", "truenas"]),
    ("Hardware", "Hardware / Firmware",
     ["firmware", "bios", "uefi", "bmc", "idrac", "ilo", "nvidia", "intel", "amd", "supermicro", "lenovo", "gpu driver"]),
    ("Middleware", "Middleware",
     ["nginx", "apache http", "apache tomcat", "tomcat", "kafka", "rabbitmq", "activemq", "jboss", "wildfly", "websphere",
      "weblogic", "haproxy", "envoy", "traefik"]),
    ("Cloud", "Cloud",
     ["amazon web services", "aws", "azure", "google cloud", "gcp", "openstack", "alibaba cloud"]),
    ("OS", "Operating Systems",
     ["linux kernel", "windows", "red hat enterprise", "rhel", "ubuntu", "debian", "suse", "vmware", "esxi", "vcenter",
      "macos", "freebsd", "hyper-v", "proxmox", "kvm"]),
]

_COMPILED = [
    (domain, tag, re.compile(r"(?<![a-z0-9])(?:" + "|".join(re.escape(k) for k in kws) + r")(?![a-z0-9])", re.I))
    for domain, tag, kws in DOMAIN_RULES
]


def map_domain(text: str, default: str = "Security", default_tag: str = "Security Advisories"):
    """Returns (category, subTag) for free text such as a CVE description plus CPE strings."""
    haystack = text or ""
    for domain, tag, pattern in _COMPILED:
        if pattern.search(haystack):
            return domain, tag
    return default, default_tag
