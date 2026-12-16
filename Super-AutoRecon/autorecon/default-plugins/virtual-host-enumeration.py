from autorecon.plugins import ServiceScan
import asyncio
import requests
import urllib3
import os, random, string

urllib3.disable_warnings()

class VirtualHost(ServiceScan):
    def __init__(self):
        super().__init__()
        self.name = 'Virtual Host Enumeration'
        self.slug = 'vhost-enum'
        self.tags = ['default', 'safe', 'http', 'long']

    def configure(self):
        self.add_option('hostname', help='The hostname to use as the base host (e.g. example.com) for virtual host enumeration. Default: %(default)s')
        self.add_list_option('wordlist', default=['/usr/share/seclists/Discovery/DNS/subdomains-top1million-110000.txt'], help='The wordlist(s) to use when enumerating virtual hosts. Separate multiple wordlists with spaces. Default: %(default)s')
        self.add_option('threads', default=10, help='The number of threads to use when enumerating virtual hosts. Default: %(default)s')
        self.match_service_name('^http')
        self.match_service_name('^nacn_http$', negative_match=True)
        self.match_port('tcp', [5985, 5986, 47001], negative_match=True)   # WinRM / HTTPAPI: not a web application

    async def run(self, service):
        hostnames = []
        if self.get_option('hostname'):
            hostnames.append(self.get_option('hostname'))
        # A single-label machine name (for example WEB01) is not a DNS base domain; FUZZ.WEB01
        # resolves to nothing and the whole wordlist comes back as the wildcard response.
        if service.target.type == 'hostname' and '.' in service.target.address and service.target.address not in hostnames:
            hostnames.append(service.target.address)
        if self.get_global('domain') and '.' not in self.get_global('domain'):
            service.warn('Virtual host enumeration: --global.domain "' + self.get_global('domain') + '" has no dot and is ignored. Pass the full domain, e.g. corp.local')
        elif self.get_global('domain') and self.get_global('domain') not in hostnames:
            hostnames.append(self.get_global('domain'))

        if not hostnames:
            service.info('No DNS base domain was available (single-label machine names are skipped). Supply --vhost-enum.hostname or --global.domain to run virtual host enumeration.')
            return

        scheme   = 'https' if service.secure else 'http'
        ip_url   = f"{scheme}://{service.target.address}:{service.port}/"
        scandir  = os.path.join(service.target.scandir, f"{service.protocol}{service.port}")
        protocol = service.protocol
        port     = service.port

        for wordlist in self.get_option('wordlist'):
            name = os.path.splitext(os.path.basename(wordlist))[0]

            for hostname in hostnames:
                # Wildcard probe — get baseline status and size
                wildcard_status = None
                wildcard_sizes  = []

                for i in range(3):
                    fuzz_host = ''.join(random.choice(string.ascii_letters) for _ in range(20)) + '.' + hostname
                    try:
                        resp = await asyncio.to_thread(
                            requests.get,
                            ip_url,
                            headers={'Host': fuzz_host, 'User-Agent': 'Vhost Finder'},
                            verify=False,
                            allow_redirects=False,
                            timeout=10,
                        )
                        wildcard_status = resp.status_code
                        wildcard_sizes.append(len(resp.content))
                    except requests.exceptions.RequestException:
                        pass

                filter_sizes = list(set(wildcard_sizes))
                filter_codes = [str(wildcard_status)] if wildcard_status else []

                if not filter_codes and not filter_sizes:
                    service.info(f'Could not establish wildcard baseline for {hostname}. Skipping.')
                    continue

                outfile = os.path.join(scandir, f"{protocol}_{port}_{scheme}_{hostname}_vhosts_{name}.txt")

                # service.execute() is what records the command in _commands.log, registers the
                # process with the engine, and routes a non-zero exit into _errors.log. Driving ffuf
                # through create_subprocess_exec skipped all three: ffuf's errors went to DEVNULL, so
                # an empty results file could not be told apart from a missing wordlist or an
                # unreachable host, and the command could not be cited as the one that found a vhost.
                cmd = 'ffuf -u {http_scheme}://{addressv6}:{port}/'
                cmd += ' -H "Host: FUZZ.' + hostname + '"'
                cmd += ' -H "User-Agent: Vhost Finder"'
                cmd += ' -w "' + wordlist + '"'
                cmd += ' -t ' + str(self.get_option('threads'))
                cmd += ' -mc all -maxtime 900 -noninteractive -s'

                if filter_codes:
                    cmd += ' -fc ' + ','.join(filter_codes)
                if filter_sizes:
                    cmd += ' -fs ' + ','.join(str(s) for s in filter_sizes)

                # future_outfile tells the reports which file this command produced without handing
                # the writing to AutoRecon, since the hits are filtered as they stream in.
                process, stdout, stderr = await service.execute(
                    cmd, blocking=False, future_outfile=os.path.basename(outfile)
                )

                with open(outfile, 'w') as f:
                    while True:
                        line = await stdout.readline()
                        if line is None:
                            break
                        hit = line.strip()
                        if hit and '#' not in hit:
                            f.write(hit + '\n')
                            f.flush()

                await process.wait()