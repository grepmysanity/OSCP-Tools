from autorecon.plugins import ServiceScan


class HTTPAuth(ServiceScan):
    def __init__(self):
        super().__init__()
        self.name = "HTTP Authenticated Pass"
        self.slug = "http-auth"
        self.tags = ["auth-pass", "local-addition"]

    def check(self):
        if self.get_global("cookie"):
            self.error("Authenticated AutoRecon is disabled because session credentials could be logged.")
            return False

    async def run(self, service):
        return
