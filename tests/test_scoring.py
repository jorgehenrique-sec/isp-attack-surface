"""Testes rápidos do motor de risco, sem rede."""

import copy
import unittest

from isp_attack_surface.model import CertInfo, Finding, ScanResult, Service, WebProbe, PanelHit
from isp_attack_surface import scoring


def make_result():
    r = ScanResult(target="teste.local", target_kind="domain")
    tls = CertInfo(host="teste.local:443", subject="CN=teste.local",
                   issuer="CN=teste.local", days_left=-3, tls_versions=["TLSv1.2"])
    tls.self_signed = True
    r.services.append(Service(host="teste.local", ip="10.0.0.1", port=443,
                              service="https", tls=tls))
    r.services.append(Service(host="teste.local", ip="10.0.0.1", port=23, service="telnet"))
    w = WebProbe(host="teste.local", url="https://teste.local/", status=200)
    r.web_probes.append(w)
    r.panels.append(PanelHit(host="teste.local", path="/admin", url="https://teste.local/admin",
                             status=200, name="Admin genérico", family="painel",
                             auth_wall=False))
    r.stats = {"live_subdomains": 3, "dead_subdomains": 1, "open_ports_total": 2,
               "panels_unprotected": 1}
    return r


class ScoringTest(unittest.TestCase):
    def test_cert_vencido_gera_critical(self):
        r = scoring.evaluate(make_result())
        fids = {f.fid for f in r.findings}
        self.assertIn("tls.vencido", fids)
        self.assertIn("protocolo.legado", fids)

    def test_nota_dentro_do_intervalo(self):
        r = scoring.evaluate(make_result())
        self.assertGreaterEqual(r.risk_score, 0)
        self.assertLessEqual(r.risk_score, 100)
        self.assertIn(r.grade, list("ABCDF"))

    def test_painel_aberto_e_pior_que_protegido(self):
        aberto = make_result()
        protegido = make_result()
        protegido.panels[0].auth_wall = True
        self.assertGreater(scoring.evaluate(aberto).risk_score,
                           scoring.evaluate(protegido).risk_score)

    def test_saturacao_suave(self):
        """Dez mil TLS fracos não devem estourar o teto da categoria."""
        r = make_result()
        for i in range(200):
            tls = CertInfo(host=f"h{i}:443", subject="a", issuer="b",
                           tls_versions=["TLSv1", "TLSv1.1"])
            tls.days_left = 5
            r.services.append(Service(host=f"h{i}", ip="10.0.0.2", port=443, tls=tls))
        scores = scoring.evaluate(r).category_scores
        self.assertLessEqual(scores["tls"]["score"], scores["tls"]["cap"])


if __name__ == "__main__":
    unittest.main()
