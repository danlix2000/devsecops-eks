"""Exercise host prerequisite decisions without contacting registries or a Docker engine."""
from helpers import ScriptTest


class HostChecks(ScriptTest):
    def setUp(self):
        super().setUp()
        (self.root / ".git").mkdir()
        self.stub("git", """
        case "$*" in
          "rev-parse --show-toplevel") echo "$PWD";;
          "rev-parse --verify HEAD") [[ ${FAULT:-} != head ]];;
          "rev-parse --is-shallow-repository")
            if [[ ${FAULT:-} == shallow ]]; then echo true; else echo false; fi;;
          "status --porcelain --untracked-files=all")
            [[ ${FAULT:-} != status ]] || exit 1
            if [[ ${FAULT:-} == dirty ]]; then echo " M requirements-dev.txt"; fi;;
          *) exit 97;;
        esac""")
        self.stub("python3.13", '[[ "$*" == "-I -" && ${FAULT:-} != python ]]')
        self.stub("docker", """
        case "$1" in
          context) echo unix:///var/run/docker.sock;;
          buildx) [[ ${FAULT:-} != buildx ]];;
          version)
            [[ ${FAULT:-} != daemon ]] || exit 1
            if [[ ${FAULT:-} == architecture ]]; then echo linux/arm64; else echo linux/amd64; fi;;
          *) exit 97;;
        esac""")

    def test_preflight_stops_before_downloads_and_installation(self):
        self.script("validate-on-host", "--preflight")
        commands = self.log.read_text()
        self.assertIn("docker version", commands)
        self.assertNotIn("ls-remote", commands)
        self.assertNotIn("-m venv", commands)
        self.assertNotIn("docker pull", commands)

    def test_invalid_prerequisites_block_the_full_run(self):
        for fault in ("head", "shallow", "dirty", "status", "python", "daemon", "architecture"):
            with self.subTest(fault=fault):
                self.script("validate-on-host", FAULT=fault, ok=False)
        self.script("validate-on-host", DOCKER_HOST="tcp://remote.invalid:2376", ok=False)
        self.assertNotIn("-m venv", self.log.read_text())
        self.assertNotIn("ls-remote", self.log.read_text())

    def test_unknown_options_fail_before_probing_the_host(self):
        self.script("validate-on-host", "--unknown", ok=False)
        self.assertEqual(self.log.read_text(), "")

    def test_container_mode_requires_local_buildkit_before_downloads(self):
        for env in ({"FAULT": "buildx"}, {"BUILDX_BUILDER": "remote"}, {"DOCKER_BUILDKIT": "0"}):
            with self.subTest(env=env):
                self.script("validate-on-host", "--container", ok=False, **env)
        commands = self.log.read_text()
        self.assertEqual(commands.count("docker buildx version"), 3)
        self.assertNotIn("-m venv", commands)
        self.assertNotIn("ls-remote", commands)
