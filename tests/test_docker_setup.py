"""docker/setup.sh, the questions that set zsazsa up in Docker, and the compose files.

It pins that the answers become the settings written to the config and the .env
the compose files read, that what an existing configuration holds is not asked
again, and that the keys among the answers reach the container on standard
input rather than as arguments. The script is sourced in a temporary copy of
docker/ and its functions are called one by one; docker itself is a stub, so
nothing is built or started.

    python -m unittest tests.test_docker_setup
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# What the script does after the questions, minus building and starting.
QUESTIONS = """source docker/setup.sh
init_answers
interview
confirm_plan
printf '%s\\0' ${SETTINGS[@]+"${SETTINGS[@]}"} > settings.bin
write_env
"""


@unittest.skipUnless(shutil.which("bash"), "needs bash")
class SetupScript(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "zsazsa"
        shutil.copytree(ROOT / "docker", self.root / "docker", ignore=shutil.ignore_patterns("volumes", ".env", "__pycache__"))
        # configure.py writes the config through core.atomic_write.
        shutil.copytree(ROOT / "core", self.root / "core", ignore=shutil.ignore_patterns("__pycache__"))
        (self.root / "config").mkdir()
        shutil.copy(ROOT / "config" / "__init__.py.example", self.root / "config")
        self.bin = Path(tmp.name) / "bin"
        self.bin.mkdir()
        self.fake("docker", "exit 1")
        self.fake("getent", "exit 1")

    def fake(self, tool, body):
        """A stand-in for a command, so nothing depends on this machine."""
        (self.bin / tool).write_text(f"#!/bin/sh\n{body}\n")
        (self.bin / tool).chmod(0o755)

    def run_bash(self, script, answers=(), expect_success=True):
        (self.root / "run.sh").write_text(script)
        env = dict(os.environ, PATH=f"{self.bin}:{Path(sys.executable).parent}:/usr/bin:/bin", NO_COLOR="1")
        result = subprocess.run(["bash", "run.sh"], cwd=self.root, env=env, text=True, timeout=20,
                                input="".join(f"{a}\n" for a in answers), capture_output=True)
        self.assertEqual(result.returncode == 0, expect_success, result.stdout + result.stderr)
        return result.stdout + result.stderr

    def settings(self):
        return [s for s in (self.root / "settings.bin").read_text().split("\0") if s]

    def env(self):
        return dict(line.split("=", 1) for line in (self.root / "docker" / ".env").read_text().splitlines()
                    if line and not line.startswith("#"))

    def existing_config(self, text):
        path = self.root / "docker" / "volumes" / "config" / "__init__.py"
        path.parent.mkdir(parents=True)
        path.write_text(text)

    def test_values_are_read_quoted_unquoted_and_missing(self):
        (self.root / "sample.py").write_text("A = 'one'\nB = \"two\"\nC = False  # note\nD = 5000\nE = ''\n")
        output = self.run_bash("source docker/setup.sh\nfor k in A B C D E F; do config_value $k sample.py; echo; done\n")
        self.assertEqual(output.split("\n")[:6], ["one", "two", "False", "5000", "", ""])

    def test_input_that_ends_stops_the_script_instead_of_asking_forever(self):
        output = self.run_bash(QUESTIONS, ["n", "1", ""], expect_success=False)
        self.assertIn("Input ended.", output)

    def test_a_new_configuration_with_redis_on_this_host(self):
        output = self.run_bash(QUESTIONS, [
            "n",                                           # nothing to import
            "1", "", "", "",                               # MISP on this host, its Redis on 127.0.0.1
            "https://misp.example.org", "key1", "y",       # MISP address, key, TLS
            "n",                                           # no single sign-on
            "", "5055", "n",                               # address, port, no proxy now
            "y", "n",                                      # analyser and collector, no misp-scraper
            "y"])                                          # go ahead
        settings = self.settings()
        for expected in ("MISP_WEBAPP_URL=https://misp.example.org", "MISP_WEBAPP_KEY=key1",
                         "MISP_WEBAPP_VERIFYCERT=True", "MISP_SESSION_REDIRECT_TO_LOGIN=False",
                         "JOB_REDIS_HOST=127.0.0.1", "MISP_SCRAPER_ENABLED=False"):
            self.assertIn(expected, settings)
        env = self.env()
        self.assertEqual(env["COMPOSE_FILE"], "docker-compose.yml:docker-compose.host.yml")
        self.assertEqual(env["COMPOSE_PROFILES"], "scheduled")
        self.assertEqual((env["ZSAZSA_BIND"], env["ZSAZSA_PORT"]), ("127.0.0.1", "5055"))
        self.assertEqual((self.root / "docker" / ".env").stat().st_mode & 0o777, 0o600)
        self.assertIn("Single sign-on     off", output)

        # The settings are what configure.py writes into the config.
        subprocess.run([sys.executable, "docker/configure.py", "-"], cwd=self.root, check=True, capture_output=True,
                       input="".join(s + "\0" for s in settings), text=True)
        namespace = {}
        exec((self.root / "config" / "__init__.py").read_text(), namespace)
        self.assertEqual((namespace["MISP_WEBAPP_KEY"], namespace["JOB_REDIS_PORT"]), ("key1", 6379))
        self.assertIs(namespace["MISP_WEBAPP_VERIFYCERT"], True)

    def test_an_existing_configuration_is_not_asked_again(self):
        self.existing_config(
            "MISP_WEBAPP_URL = 'https://misp.example.org'\nMISP_WEBAPP_KEY = 'k'\nMISP_SCRAPER_ENABLED = False\n"
            "MISP_SESSION_REDIRECT_TO_LOGIN = True\nMISP_SESSION_REDIS_HOST = '10.0.0.5'\n")
        (self.root / "docker" / ".env").write_text("ZSAZSA_BIND=0.0.0.0\nZSAZSA_PORT=5055\n")
        output = self.run_bash(QUESTIONS, [
            "y",                  # keep the configuration
            "2",                  # MISP on another host: no proxy to set up here
            "", "",               # address and port: the ones of the run before
            "n",                  # no analyser and collector
            "y"])
        for question in ("MISP URL", "MISP API key", "Redis host", "Use single sign-on", "Use misp-scraper"):
            self.assertNotIn(question, output)
        self.assertEqual(self.settings(), [])
        self.assertEqual((self.env()["COMPOSE_FILE"], self.env()["COMPOSE_PROFILES"]), ("docker-compose.yml", ""))
        self.assertEqual((self.env()["ZSAZSA_BIND"], self.env()["ZSAZSA_PORT"]), ("0.0.0.0", "5055"))
        self.assertIn("Single sign-on     on", output)

    def test_misp_docker_s_redis_puts_zsazsa_on_its_network(self):
        self.existing_config(
            "MISP_WEBAPP_URL = 'https://misp.example.org'\nMISP_WEBAPP_KEY = 'k'\nMISP_SCRAPER_ENABLED = False\n"
            "MISP_SESSION_REDIRECT_TO_LOGIN = True\nMISP_SESSION_REDIS_HOST = 'misp-docker-redis-1'\n")
        # docker inspect names the network the Redis container is on.
        self.fake("docker", 'if [ "$1" = inspect ]; then echo "misp-docker_default "; exit 0; fi\nexit 1')
        output = self.run_bash(QUESTIONS, ["y", "3", "", "", "n", "n", "y"])
        env = self.env()
        self.assertEqual(env["COMPOSE_FILE"], "docker-compose.yml:docker-compose.misp-docker.yml")
        self.assertEqual(env["MISP_NETWORK"], "misp-docker_default")
        self.assertIn("Set up the /zsazsa proxy now?", output)

    def test_the_containers_are_recreated_so_they_read_the_changed_configuration(self):
        self.run_bash('source docker/setup.sh\ninit_answers\nVOL=$PWD/volumes\n'
                      'dc() { echo "$*" >> dc.txt; }\nwrite_docker_config() { :; }\ndocker_apply\n')
        self.assertIn("up -d --force-recreate", (self.root / "dc.txt").read_text())

    def test_a_second_zsazsa_gets_a_project_name_of_its_own(self):
        """Under the name of the first, Compose replaced its containers."""
        first = self.root.parent / "first"
        first.mkdir()
        self.fake("docker", f'case "$*" in "ps "*project=zsazsa\\ *) echo "{first}";; *) exit 1;; esac')
        script = "source docker/setup.sh\ninit_answers\nask_project\nwrite_env\n"
        output = self.run_bash(script, ["Second One", "zsazsa", "zsazsa-second"])
        self.assertEqual(output.count(f"already used in {first}"), 2)
        self.assertIn("lower case", output)
        self.assertEqual(self.env()["COMPOSE_PROJECT_NAME"], "zsazsa-second")
        self.assertNotIn("Project name", self.run_bash(script))
        self.assertEqual(self.env()["COMPOSE_PROJECT_NAME"], "zsazsa-second")

    def test_a_second_zsazsa_keeps_its_own_background_jobs(self):
        """On the Redis of the first, each listed the other's jobs as its own."""
        script = ("source docker/setup.sh\ninit_answers\nask_project\n"
                  "printf '%s\\0' ${SETTINGS[@]+\"${SETTINGS[@]}\"} > settings.bin\nwrite_env\n")
        self.run_bash(script)
        self.assertNotIn("JOB_REDIS_KEY", " ".join(self.settings()))
        (self.root / "docker" / ".env").write_text("COMPOSE_PROJECT_NAME=zsazsa-second\n")
        self.run_bash(script)
        self.assertIn("JOB_REDIS_KEY=zsazsa-second:jobs", self.settings())

    def test_a_file_is_read_through_the_image_of_this_zsazsa(self):
        self.fake("docker", 'echo "$*" >> docker.log; [ "$1" = image ]')
        self.run_bash("source docker/setup.sh\ninit_answers\nPROJECT=zsazsa-second\n"
                      "copy_out /etc hostname out.txt || true\n")
        calls = (self.root / "docker.log").read_text()
        self.assertIn("image inspect zsazsa-second:latest", calls)
        self.assertIn(" zsazsa-second:latest /v/hostname", calls)
        self.assertNotIn(" zsazsa:latest", calls)

    def test_setting_up_the_same_zsazsa_again_keeps_its_project_name(self):
        self.fake("docker", f'[ "$1" = ps ] && echo "{self.root}/docker"')
        output = self.run_bash("source docker/setup.sh\ninit_answers\nask_project\nwrite_env\n")
        self.assertNotIn("Project name", output)
        self.assertEqual(self.env()["COMPOSE_PROJECT_NAME"], "zsazsa")

    def test_each_use_of_redis_is_shown_with_its_own_host(self):
        self.existing_config(
            "MISP_WEBAPP_URL = 'https://misp.example.org'\nMISP_WEBAPP_KEY = 'k'\nMISP_SCRAPER_ENABLED = False\n"
            "MISP_SESSION_REDIS_HOST = '10.0.0.5'\nSCRAPER_REDIS_HOST = '10.0.0.6'\nJOB_REDIS_HOST = '10.0.0.7'\n"
            "MISP_SESSION_REDIRECT_TO_LOGIN = False\n")
        output = self.run_bash(QUESTIONS, ["y", "2", "", "", "n", "y"])
        for row in ("Redis, sign-on     10.0.0.5:6379", "Redis, scraper     10.0.0.6:6379",
                    "Redis, jobs        10.0.0.7:6379"):
            self.assertIn(row, output)

    def test_typed_keys_reach_the_container_on_standard_input_not_as_arguments(self):
        """Arguments of a running process can be read by every user of the host."""
        self.run_bash('source docker/setup.sh\ninit_answers\n'
                      'SETTINGS=("MISP_WEBAPP_KEY=typed-secret" "JOB_REDIS_PASSWORD=redis-secret" "MISP_URL=")\n'
                      'dc() { printf "%s\\n" "$@" > args.txt; cat > stdin.bin; }\nwrite_docker_config\n')
        arguments = (self.root / "args.txt").read_text()
        for secret in ("typed-secret", "redis-secret"):
            self.assertNotIn(secret, arguments)
        self.assertEqual((self.root / "stdin.bin").read_text().split("\0")[:-1],
                         ["MISP_WEBAPP_KEY=typed-secret", "JOB_REDIS_PASSWORD=redis-secret", "MISP_URL="])

    def test_an_import_this_user_cannot_read_is_read_through_docker_from_where_it_is(self):
        """It used to read the configuration in docker/volumes instead."""
        other = self.root / "elsewhere"
        other.mkdir()
        (other / "old.py").write_text("MISP_WEBAPP_URL = 'https://misp.example.org'\n")
        (other / "old.py").chmod(0)
        self.addCleanup((other / "old.py").chmod, 0o600)
        if os.access(other / "old.py", os.R_OK):
            self.skipTest("this user reads every file")
        self.run_bash('source docker/setup.sh\ninit_answers\n'
                      'copy_out() { printf "%s %s" "$1" "$2" > copied.txt; return 1; }\nask_config_source\n',
                      ["y", str(other / "old.py")])
        self.assertEqual((self.root / "copied.txt").read_text(), f"{other} old.py")

    def test_a_url_for_the_scraper_folder_is_asked_again(self):
        """git clone took the URL for the folder to clone into, and failed."""
        output = self.run_bash('source docker/setup.sh\ninit_answers\n'
                               'SCRAPER_USED=yes SCR_URL=https://misp.example.org SCR_KEY=k\n'
                               'ask_scraper\nprintf "%s %s" "$SCRAPER_DIR" "$SCRAPER_CLONE" > scraper.txt\n',
                               ["y", "https://github.com/cudeso/misp-scraper", "checkouts/misp-scraper", "y", ""])
        self.assertIn("That is a URL", output)
        # Relative to where the setup runs, which Compose would read from docker/.
        self.assertEqual((self.root / "scraper.txt").read_text(), f"{self.root}/checkouts/misp-scraper yes")

    def test_a_url_an_earlier_run_stored_is_not_offered_as_the_folder(self):
        (self.root / "docker" / ".env").write_text("SCRAPER_DIR=https://github.com/cudeso/misp-scraper\n")
        output = self.run_bash('source docker/setup.sh\ninit_answers\n'
                               'SCRAPER_USED=yes SCR_URL=https://misp.example.org SCR_KEY=k\n'
                               'ask_scraper\nprintf "%s" "$SCRAPER_DIR" > scraper.txt\n', ["y", "", "y", ""])
        self.assertNotIn("https://github.com/cudeso/misp-scraper]", output)
        self.assertEqual((self.root / "scraper.txt").read_text(), f"{Path(self.root).parent}/misp-scraper")

    def test_a_relative_import_path_is_made_absolute_for_docker(self):
        """docker run -v takes a relative path for the name of a volume."""
        (self.root / "old.py").write_text("MISP_WEBAPP_URL = 'https://misp.example.org'\n")
        self.run_bash('source docker/setup.sh\ninit_answers\nask_config_source\nprintf "%s" "$IMPORT" > import.txt\n',
                      ["y", "old.py"])
        self.assertEqual((self.root / "import.txt").read_text(), f"{self.root}/old.py")

    def test_the_scraper_check_passes_a_marker_with_a_space_as_one_value(self):
        self.run_bash('source docker/setup.sh\ninit_answers\n'
                      'zpy() { printf "starting\\nzsazsa:source=\\"misp scraper\\"\\nurls\\n"; }\n'
                      'dc() { printf "%s\\n" "$@" > dc-args.txt; echo True; }\n'
                      'check_scraper_config\nprintf "%s\\n" "${DONE[@]}" > done.txt\n')
        arguments = (self.root / "dc-args.txt").read_text().splitlines()
        self.assertEqual(arguments[-2:], ['zsazsa:source="misp scraper"', "urls"])
        self.assertIn("misp-scraper is configured", (self.root / "done.txt").read_text())

    def scraper_channel(self, config="", keep="no", copied="no"):
        """The channel zsazsa is told to use, if any, and the one misp-scraper gets."""
        scraper = self.root / "misp-scraper"
        (scraper / "docker").mkdir(parents=True, exist_ok=True)
        (scraper / "docker" / "Dockerfile").touch()
        (scraper / "feedlist.json").write_text("[]")
        (self.root / "docker" / ".env").write_text(f"SCRAPER_DIR={scraper}\n")
        self.run_bash('source docker/setup.sh\ninit_answers\n'
                      f'KEEP={keep} COPIED={copied} CFG_SCRAPER_REDIS_CHANNEL={config}\n'
                      'SCRAPER_USED=yes SCR_URL=https://misp.example.org SCR_KEY=k\nask_scraper\n'
                      "printf '%s\\0' ${SETTINGS[@]+\"${SETTINGS[@]}\"} > settings.bin\n"
                      'copy_scraper_files() { cp "$1/scraper.py" written.py; }\ncheck_scraper_config() { :; }\n'
                      'write_scraper_config\n', ["y", "", ""])
        written = [line for line in (self.root / "written.py").read_text().splitlines() if line.startswith("redis_channel")]
        self.assertEqual(len(written), 1)
        return self.settings(), written[0].split('"')[1]

    def test_a_scraper_set_up_here_listens_on_a_channel_of_its_own(self):
        """On one channel, each install's scraper also fetched the articles of the other."""
        channels = set()
        for config, keep, copied in (("", "no", "no"), ("urls", "yes", "no"), ("urls:first", "no", "no"),
                                     ("urls:first", "yes", "yes")):
            with self.subTest(config=config, keep=keep, copied=copied):
                settings, channel = self.scraper_channel(config, keep, copied)
                self.assertRegex(channel, r"^urls:[0-9a-f]{16}$")
                self.assertEqual(settings, [f"SCRAPER_REDIS_CHANNEL={channel}"])
                channels.add(channel)
        self.assertEqual(len(channels), 4)

    def test_a_channel_already_chosen_is_given_to_the_scraper(self):
        self.assertEqual(self.scraper_channel("team-a", keep="yes"), ([], "team-a"))

    def test_a_kept_scraper_on_the_shared_channel_is_pointed_out(self):
        output = self.run_bash('source docker/setup.sh\ninit_answers\n'
                               'zpy() { printf "marker\\nurls\\n"; }\ndc() { echo True; }\n'
                               'check_scraper_config\nprintf "%s\\n" "${NEXT[@]}"\n')
        self.assertIn("shared channel 'urls'", output)

    def test_the_scraper_config_follows_the_tls_answer(self):
        scraper = self.root / "misp-scraper"
        scraper.mkdir()
        (scraper / "feedlist.json").write_text("[]")
        self.run_bash('source docker/setup.sh\ninit_answers\n'
                      f'SCRAPER_DIR={scraper}\nSCRAPER_MISP_URL=https://misp.example.org\n'
                      'SCRAPER_MISP_KEY=k\nSCRAPER_MISP_VERIFY=True\n'
                      'copy_scraper_files() { cp "$1/scraper.py" written.py; }\ncheck_scraper_config() { :; }\n'
                      'write_scraper_config\n')
        written = (self.root / "written.py").read_text().splitlines()
        for line in ('misp_url = "https://misp.example.org"', 'misp_key = "k"', "misp_verifycert = True"):
            self.assertIn(line, written)

    def write_scraper_config(self):
        scraper = self.root / "misp-scraper"
        scraper.mkdir(exist_ok=True)
        (scraper / "feedlist.json").write_text("[]")
        self.run_bash('source docker/setup.sh\ninit_answers\n'
                      f'SCRAPER_DIR={scraper}\nSCRAPER_MISP_URL=https://misp.example.org\n'
                      'SCRAPER_MISP_KEY=k\nSCRAPER_MISP_VERIFY=True\n'
                      'copy_scraper_files() { cp "$1/scraper.py" written.py; }\ncheck_scraper_config() { :; }\n'
                      'write_scraper_config\n')
        return (self.root / "written.py").read_text()

    def test_each_scraper_config_gets_a_flask_secret_key_of_its_own(self):
        # The template once had misp-scraper's example key, so every Docker
        # install shared one that is on GitHub for anyone to read.
        keys = []
        for _ in range(2):
            lines = [line for line in self.write_scraper_config().splitlines()
                     if line.startswith("flask_secret_key = ")]
            self.assertEqual(len(lines), 1)
            keys.append(lines[0].split('"')[1])
        self.assertNotEqual(keys[0], keys[1])
        for key in keys:
            self.assertRegex(key, r"^[0-9a-f]{64}$")

    def apply_nginx(self, containers, project="zsazsa", exec_fails="", mounted=False, up="mounts", files=None):
        """Runs apply_nginx against a docker stand-in that lists containers and logs what is done.

        misp-nginx is a read-only container, as in misp-docker: docker cp into it fails. It has the
        folder with the rule when ``mounted``, or once Compose has recreated it with that mount."""
        log, state = self.root / "docker.log", self.root / "mounted"
        self.misp = self.root.parent / "misp-docker"
        self.misp.mkdir(exist_ok=True)
        (self.misp / "docker-compose.yml").touch()
        state.unlink(missing_ok=True)
        if mounted:
            state.touch()
        files = files or f"{self.misp}/docker-compose.yml"
        recreate = {"mounts": f"touch {state}", "ignores": ":", "fails": "exit 1"}[up]
        self.fake("docker", f"""echo "$*" >> {log}
case "$*" in
ps\\ *) printf "%s\\n" {containers} ;;
inspect*working_dir*) echo "{self.misp}" ;;
inspect*config_files*) echo "{files}" ;;
inspect*environment_file*) echo "" ;;
inspect*compose.project*) echo misp ;;
inspect*Mounts*) [ ! -e {state} ] || echo "/etc/nginx/certs /docker-entrypoint.d/05-zsazsa " ;;
cp*misp-nginx:*) echo "container rootfs is marked read-only" >&2; exit 1 ;;
compose*" up "*) {recreate} ;;
esac
case "$*" in *"{exec_fails}"*) [ -n "{exec_fails}" ] && exit 1;; esac
exit 0""")
        output = self.run_bash(f"source docker/setup.sh\ninit_answers\nMISP_WHERE=3 MISP_NETWORK=misp-docker_default "
                               f"PROJECT={project} DIR=$PWD/docker\napply_nginx\n"
                               "printf '%s\\n' ${DONE[@]+\"${DONE[@]}\"} ${NEXT[@]+\"${NEXT[@]}\"}\n"
                               "printf 'PROBLEM %s\\n' ${PROBLEMS[@]+\"${PROBLEMS[@]}\"}\n")
        return output, log.read_text()

    def test_misp_nginx_gets_the_rule_from_a_folder_compose_mounts_in_every_new_container(self):
        output, calls = self.apply_nginx("misp-core misp-nginx")
        self.assertIn("misp-nginx (misp-nginx) proxies /zsazsa", output)
        self.assertNotIn("PROBLEM misp", output)
        self.assertNotIn("cp ", calls)
        self.assertNotIn("-u 0", calls)
        self.assertRegex(calls, r"compose .*-p misp up -d --no-deps .*misp-nginx")
        self.assertIn("./zsazsa-nginx:/docker-entrypoint.d/05-zsazsa:ro",
                      (self.misp / "docker-compose.override.yml").read_text())
        hook, script = self.misp / "zsazsa-nginx" / "zsazsa.sh", self.misp / "zsazsa-nginx" / "zsazsa-nginx"
        self.assertIn("zsazsa-nginx zsazsa zsazsa:5000", hook.read_text())
        # nginx's user reads them in the container, and its entrypoint runs what is executable.
        self.assertEqual([f.stat().st_mode & 0o777 for f in (hook, script, hook.parent)], [0o755] * 3)

    def test_a_second_zsazsa_in_misp_nginx_only_adds_its_own_start_script(self):
        self.apply_nginx("misp-core misp-nginx")
        (self.root / "docker.log").unlink()
        output, calls = self.apply_nginx("misp-core misp-nginx", project="zsazsa-second", mounted=True)
        self.assertIn("proxies /zsazsa-second", output)
        self.assertNotIn(" up ", calls)
        self.assertIn("exec misp-nginx bash /docker-entrypoint.d/05-zsazsa/zsazsa-nginx zsazsa-second zsazsa-second:5000", calls)
        self.assertEqual({f.name for f in (self.misp / "zsazsa-nginx").iterdir()},
                         {"zsazsa-nginx", "zsazsa.sh", "zsazsa-second.sh"})

    def test_a_compose_setup_of_one_s_own_is_left_alone_and_the_lines_to_add_are_shown(self):
        misp = self.root.parent / "misp-docker"
        misp.mkdir()
        override = misp / "docker-compose.override.yml"
        for text, files in (("services: {}\n", None), (None, f"{misp}/docker-compose.yml,{misp}/mine.yml")):
            with self.subTest(files=files):
                override.unlink(missing_ok=True)
                if text:
                    override.write_text(text)
                output, calls = self.apply_nginx("misp-core misp-nginx", files=files)
                self.assertIn("PROBLEM misp-nginx (misp-nginx) does not proxy /zsazsa", output)
                self.assertIn("./zsazsa-nginx:/docker-entrypoint.d/05-zsazsa:ro", output)
                self.assertNotIn(" up ", calls)
                self.assertEqual(override.read_text() if override.exists() else None, text)

    def test_a_recreated_misp_nginx_that_fails_or_misses_the_folder_is_put_back(self):
        for up in ("fails", "ignores"):
            with self.subTest(up=up):
                (self.root / "docker.log").unlink(missing_ok=True)
                output, calls = self.apply_nginx("misp-core misp-nginx", up=up)
                self.assertIn("PROBLEM misp-nginx (misp-nginx) does not proxy /zsazsa", output)
                self.assertFalse((self.misp / "docker-compose.override.yml").exists())
                self.assertEqual(calls.count(" up "), 2)

    def test_a_rule_that_did_not_get_into_nginx_is_a_problem(self):
        output, _ = self.apply_nginx("misp-core misp-nginx", exec_fails="location ^~")
        self.assertIn("PROBLEM misp-nginx (misp-nginx) does not proxy /zsazsa", output)
        self.assertNotIn("proxies /zsazsa", output)

    def test_setup_ends_with_an_error_when_the_proxy_was_not_added(self):
        self.fake("docker", "exit 0")
        script = ("source docker/setup.sh\ninterview() { init_answers; PROXY=yes MISP_WHERE=3 MISP_URL=https://m; }\n"
                  "confirm_plan() { :; }\ndocker_apply() { did Started; }\n%s\nmain\n")
        output = self.run_bash(script % "", expect_success=False)
        self.assertIn("Not done", output)
        self.assertIn("No misp-nginx or misp-core container", output)
        self.run_bash(script % "apply_nginx() { :; }")

    def test_older_misp_docker_keeps_the_rule_in_misp_core_through_customize_misp(self):
        output, calls = self.apply_nginx("misp-core", exec_fails="test -f")
        self.assertIn("misp-core:/custom/files/customize_misp.sh", calls)
        self.assertIn("exec misp-core /custom/files/zsazsa-nginx.sh zsazsa zsazsa:5000", calls)
        self.assertIn("misp-core (misp-core) proxies /zsazsa", output)

    def test_a_customised_customize_misp_is_not_changed_and_the_line_to_add_is_shown(self):
        output, calls = self.apply_nginx("misp-core", exec_fails="grep")
        self.assertIn("add this line to it: /custom/files/zsazsa-nginx.sh zsazsa zsazsa:5000", output)
        self.assertNotIn("printf", calls)

    def test_a_project_name_that_is_not_safe_is_asked_again_before_it_becomes_a_path(self):
        (self.root / "docker" / ".env").write_text("COMPOSE_PROJECT_NAME=$(touch pwned)\n")
        output = self.run_bash("source docker/setup.sh\ninit_answers\nask_project\necho \"[$PROJECT]\"\n", ["fine-name"])
        self.assertIn("not usable", output)
        self.assertIn("[fine-name]", output)
        self.assertFalse((self.root / "pwned").exists())


@unittest.skipUnless(shutil.which("bash"), "needs bash")
class NginxRule(unittest.TestCase):
    """docker/misp-docker/zsazsa-nginx.sh adds the proxy rule where nginx runs, once per path."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.bin = self.tmp / "bin"
        self.bin.mkdir()
        (self.bin / "nginx").write_text(f'#!/bin/sh\necho "$*" >> {self.tmp}/nginx.log\n')
        (self.bin / "nginx").chmod(0o755)
        self.include = self.tmp / "include"
        self.include.mkdir()

    def run_script(self, *args, core=None, include_dir=None, at_start=False):
        env = dict(os.environ, PATH=f"{self.bin}:/usr/bin:/bin")
        env.pop("NGINX_INCLUDE_DIR", None)
        env["ZSAZSA_CORE_INCLUDE"] = str(core or self.tmp / "no-such-file")
        if include_dir:
            env["NGINX_INCLUDE_DIR"] = str(include_dir)
        if at_start:
            env["ZSAZSA_NGINX_AT_START"] = "1"
        return subprocess.run(["bash", str(ROOT / "docker/misp-docker/zsazsa-nginx.sh"), *args],
                              env=env, text=True, capture_output=True, timeout=20)

    def rules(self):
        return (self.include / "conditional-headers.conf").read_text()

    def test_in_misp_core_the_rule_goes_into_its_include_file_as_before(self):
        core = self.tmp / "misp"
        core.write_text("# MISP\n")
        self.assertEqual(self.run_script(core=core).returncode, 0)
        self.run_script(core=core)
        text = core.read_text()
        self.assertEqual(text.count("location ^~ /zsazsa/ {"), 1)
        self.assertIn("set $zsazsa http://zsazsa:5000;", text)
        self.assertIn("proxy_set_header X-Forwarded-Prefix /zsazsa;", text)
        self.assertEqual((self.tmp / "nginx.log").read_text().splitlines(), ["-t -q", "-s reload", "-s reload"])

    def test_in_misp_nginx_the_rule_goes_into_the_generated_include_the_server_block_loads(self):
        self.assertEqual(self.run_script(include_dir=self.include).returncode, 0)
        self.run_script(include_dir=self.include)
        self.assertEqual(self.rules().count("location ^~ /zsazsa/ {"), 1)

    def test_at_start_the_rule_is_written_and_nginx_is_left_alone(self):
        self.assertEqual(self.run_script(include_dir=self.include, at_start=True).returncode, 0)
        self.assertIn("location ^~ /zsazsa/ {", self.rules())
        self.assertFalse((self.tmp / "nginx.log").exists())

    def test_a_second_zsazsa_gets_a_rule_of_its_own_and_the_first_stays(self):
        self.run_script(include_dir=self.include)
        for _ in range(2):
            self.run_script("zsazsa-second", "zsazsa-second:5000", include_dir=self.include)
        text = self.rules()
        self.assertEqual(text.count("location ^~ /zsazsa/ {"), 1)
        self.assertIn("set $zsazsa http://zsazsa:5000;", text)
        self.assertEqual(text.count("location ^~ /zsazsa-second/ {"), 1)
        self.assertIn("set $zsazsa http://zsazsa-second:5000;", text)
        self.assertIn("rewrite ^/zsazsa-second/(.*)$ /$1 break;", text)
        self.assertIn("proxy_set_header X-Forwarded-Prefix /zsazsa-second;", text)

    def test_misp_nginx_wins_when_it_also_has_misp_core_s_include_file(self):
        core = self.tmp / "misp"
        core.write_text("# MISP\n")
        self.run_script(core=core, include_dir=self.include)
        self.assertIn("location ^~ /zsazsa/ {", self.rules())
        self.assertNotIn("zsazsa", core.read_text())

    def test_at_start_without_nginx_include_dir_it_fails_loudly(self):
        core = self.tmp / "misp"
        core.write_text("# MISP\n")
        result = self.run_script(core=core, at_start=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn("NGINX_INCLUDE_DIR is not set", result.stderr)
        self.assertEqual(core.read_text(), "# MISP\n")

    def test_a_rule_nginx_rejects_is_taken_out_again(self):
        (self.include / "conditional-headers.conf").write_text("add_header X 1;\n")
        (self.bin / "nginx").write_text("#!/bin/sh\n[ \"$1\" = -t ] && exit 1\nexit 0\n")
        result = self.run_script(include_dir=self.include)
        self.assertEqual(result.returncode, 1)
        self.assertIn("rejected", result.stderr)
        self.assertEqual(self.rules(), "add_header X 1;\n")

    def test_without_nginx_configuration_or_with_odd_arguments_it_stops(self):
        self.assertNotEqual(self.run_script().returncode, 0)
        for args in (("a b",), ("../x",), ("ok", "host")):
            self.assertEqual(self.run_script(*args, include_dir=self.include).returncode, 2)
        self.assertFalse((self.include / "conditional-headers.conf").exists())


class ComposeYaml(unittest.TestCase):
    """The compose files are read as YAML, also on a machine without docker."""

    def test_each_compose_file_is_valid_yaml(self):
        try:
            import yaml
        except ImportError:
            self.skipTest("needs PyYAML; ComposeFiles reads them with docker compose")

        class Loader(yaml.SafeLoader):
            """Knows Compose's own !reset."""

        Loader.add_constructor("!reset", lambda loader, node: None)
        for path in sorted((ROOT / "docker").glob("docker-compose*.yml")):
            with self.subTest(path=path.name):
                self.assertIn("webapp", yaml.load(path.read_text(), Loader)["services"])



def _compose_available():
    try:
        return subprocess.run(["docker", "compose", "version"], capture_output=True, timeout=10).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


@unittest.skipUnless(_compose_available(), "needs docker compose")
class ComposeFiles(unittest.TestCase):
    """Every combination the setup can write is a valid compose project."""

    def test_misp_docker_s_network_knows_the_container_by_its_project_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name in ("docker-compose.yml", "docker-compose.misp-docker.yml"):
                shutil.copy(ROOT / "docker" / name, tmp)
            for project, alias in ((None, "zsazsa"), ("zsazsa-second", "zsazsa-second")):
                env = {k: v for k, v in os.environ.items() if not k.startswith("COMPOSE_")}
                if project:
                    env["COMPOSE_PROJECT_NAME"] = project
                result = subprocess.run(["docker", "compose", "-f", "docker-compose.yml", "-f", "docker-compose.misp-docker.yml",
                                         "config", "--format", "json"], cwd=tmp, env=env, capture_output=True, text=True, timeout=30)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(result.stdout)["services"]["webapp"]["networks"]["default"]["aliases"], [alias])

    def test_each_network_and_profile_combination_is_valid(self):
        with tempfile.TemporaryDirectory() as tmp:
            docker = Path(tmp) / "docker"
            shutil.copytree(ROOT / "docker", docker, ignore=shutil.ignore_patterns("volumes", ".env", "__pycache__"))
            for files in ("docker-compose.yml", "docker-compose.yml:docker-compose.host.yml",
                          "docker-compose.yml:docker-compose.misp-docker.yml"):
                for profiles in ("", "scheduled,scraper"):
                    with self.subTest(files=files, profiles=profiles):
                        (docker / ".env").write_text(f"COMPOSE_FILE={files}\nCOMPOSE_PROFILES={profiles}\n"
                                                     "MISP_NETWORK=misp-docker_default\nSCRAPER_DIR=/tmp\n")
                        result = subprocess.run(["docker", "compose", "config", "-q"], cwd=docker,
                                                capture_output=True, text=True, timeout=30)
                        self.assertEqual(result.returncode, 0, result.stderr)

    def test_a_second_zsazsa_builds_an_image_of_its_own(self):
        """Under one tag, building the second replaced the code the first runs."""
        with tempfile.TemporaryDirectory() as tmp:
            docker = Path(tmp) / "docker"
            shutil.copytree(ROOT / "docker", docker, ignore=shutil.ignore_patterns("volumes", ".env", "__pycache__"))
            for project, image in (("", "zsazsa:latest"), ("zsazsa-second", "zsazsa-second:latest")):
                with self.subTest(project=project):
                    (docker / ".env").write_text(f"COMPOSE_PROJECT_NAME={project}\nCOMPOSE_FILE=docker-compose.yml\n"
                                                 "COMPOSE_PROFILES=scheduled\n")
                    result = subprocess.run(["docker", "compose", "config", "--format", "json"], cwd=docker,
                                            capture_output=True, text=True, timeout=30)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    services = json.loads(result.stdout)["services"]
                    self.assertEqual({services[s]["image"] for s in ("webapp", "analyser", "imap-collector")},
                                     {image})


if __name__ == "__main__":
    unittest.main()
