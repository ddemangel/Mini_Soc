import unittest

from demo import ssh, web
from soc.__main__ import response
from soc.engine import analyse, parse


class SocTest(unittest.TestCase):
    def test_scenario(self):
        found = analyse(parse(ssh + web, 2026))
        self.assertEqual(
            [(i.ip, i.severity) for i in found], [("203.0.113.7", 3), ("198.51.100.9", 1)]
        )

    def test_sous_le_seuil(self):
        self.assertEqual(analyse(parse(ssh[:4], 2026)), [])

    def test_injection_dans_le_nom(self):
        line = (
            "Dec 24 10:00:00 srv sshd[1]: Failed password for invalid user "
            "a from 10.0.0.1 port 1 from 203.0.113.7 port 22 ssh2"
        )
        self.assertEqual(next(parse([line], 2026)).ip, "203.0.113.7")

    def test_liste_autorisee(self):
        import ipaddress

        nets = [ipaddress.ip_network("203.0.113.0/24")]
        self.assertIsNone(response("203.0.113.7", nets))


if __name__ == "__main__":
    unittest.main()
