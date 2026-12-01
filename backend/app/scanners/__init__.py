"""Package exports."""

ALLOWED_TOOLS = [
    "passive",
    "subfinder",
    "amass",
    "httpx",
    "katana",
    "gau",
    "whatweb",
    "feroxbuster",
    "nuclei",
    "zap",
]

DEFAULT_TOOLS = {
    "recon": ["subfinder", "amass", "httpx", "katana", "gau", "whatweb", "feroxbuster", "passive"],
    "web": ["passive", "whatweb", "nuclei", "zap"],
    "api": ["passive", "nuclei"],
}

TOOL_TIMEOUTS = {
    "passive": 30,
    "subfinder": 90,
    "amass": 120,
    "httpx": 90,
    "katana": 90,
    "gau": 60,
    "whatweb": 60,
    "feroxbuster": 60,
    "nuclei": 180,
    "zap": 180,
}
