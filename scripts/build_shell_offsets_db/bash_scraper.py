import logging

from shell_scraper import PackageInfo, PoolSource, ShellScraper

logger = logging.getLogger(__name__)


class BashScraper(ShellScraper):
    """Scraper for bash shell debug packages.

    Only distros whose bash dynamically links libreadline need this: owLSM's
    local ELF symbol scan finds 'readline' directly on every distro whose
    bash statically bundles it, so this table is a fallback for the
    exceptions only (currently just openSUSE).

    Unlike Debian/Ubuntu's dash debug pools (an archive that keeps several
    non-EOL package versions at once), openSUSE's debug repo is a live
    snapshot of the distribution's current state: each architecture has
    exactly one bash-debuginfo build at a time, replaced in place as the
    distro gets updates. Re-running this scraper later will pick up
    whatever build is current then.
    """

    def shell_name(self) -> str:
        return "bash"

    def target_functions(self) -> list[str]:
        return ["readline"]

    def pool_sources(self) -> list[PoolSource]:
        # One pair of URLs per currently non-EOL openSUSE Leap version (each
        # release's debug repo only ever holds that release's current build,
        # unlike Debian/Ubuntu's archived dash pools -- see the class
        # docstring). As of writing, that's Leap 16.0 and 16.1; Leap 15.6
        # went EOL 2026-04-30. When a new Leap version is released, or an
        # existing one here goes EOL, update this list to match.
        return [
            PoolSource(
                debug_pool_url="https://download.opensuse.org/debug/distribution/leap/16.1/repo/oss/x86_64/",
                package_format="rpm",
                filename_pattern="bash-debuginfo-*",
                architectures=["x86_64"],
            ),
            PoolSource(
                debug_pool_url="https://download.opensuse.org/debug/distribution/leap/16.1/repo/oss/aarch64/",
                package_format="rpm",
                filename_pattern="bash-debuginfo-*",
                architectures=["aarch64"],
            ),
            PoolSource(
                debug_pool_url="https://download.opensuse.org/debug/distribution/leap/16.0/repo/oss/x86_64/",
                package_format="rpm",
                filename_pattern="bash-debuginfo-*",
                architectures=["x86_64"],
            ),
            PoolSource(
                debug_pool_url="https://download.opensuse.org/debug/distribution/leap/16.0/repo/oss/aarch64/",
                package_format="rpm",
                filename_pattern="bash-debuginfo-*",
                architectures=["aarch64"],
            ),
        ]

    def _resolve_offsets(self, debug_elf_path, pkg, tmp_dir):
        """bash doesn't define 'readline' itself -- it dynamically links
        libreadline, so the only address to find is its PLT stub, which
        requires the real (non-debug) package: a debuginfo package's
        .dynsym/.rela.plt/.plt carry no content (see _read_plt_offsets).
        """
        real_pkg = self._real_package_info(pkg)
        real_rpm_path = self._download_package(real_pkg, tmp_dir)
        extract_dir = self._extract_rpm_to_dir(real_rpm_path, tmp_dir)
        if extract_dir is None:
            return None

        real_binary_path = self._find_file_by_name(extract_dir, "bash")
        if real_binary_path is None:
            logger.warning("Could not find 'bash' binary in %s", real_pkg.filename)
            return None

        return self._read_plt_offsets(real_binary_path, self.target_functions())

    @staticmethod
    def _real_package_info(debug_pkg: PackageInfo) -> PackageInfo:
        """Derive the real (non-debug) package's filename/URL from the
        debuginfo package's: same distro repo, same version and arch, minus
        the "/debug" pool prefix and the "-debuginfo" filename infix.
        """
        real_url = debug_pkg.url.replace("/debug/distribution/", "/distribution/", 1)
        real_url = real_url.replace("-debuginfo-", "-", 1)
        real_filename = real_url.rsplit("/", 1)[-1]
        return PackageInfo(
            filename=real_filename, url=real_url, version=debug_pkg.version, arch=debug_pkg.arch
        )
