DEFAULT_SIGNATURES = [
    # Ransomware / penghapusan backup
    "lockbit",
    "brain cipher",
    "ransom",
    "vssadmin delete shadows",
    "wmic shadowcopy delete",
    "bcdedit /set {default} recoveryenabled no",
    ".lockbit",
    # Pencurian kredensial / eksekusi mencurigakan
    "mimikatz",
    "sekurlsa::logonpasswords",
    "powershell -enc",
    "powershell -nop -w hidden",
    "certutil -urlcache",
    "cmd.exe /c whoami",
    "nc -e /bin",
    # Brute force / akun sensitif
    "failed password for root",
    "failed password for invalid user admin",
    # Web attack
    "union select",
    "' or 1=1",
    "../../etc/passwd",
    "/etc/shadow",
    "<script>alert(",
    "wp-admin/admin-ajax.php?action=revslider",
    "${jndi:ldap",
]
