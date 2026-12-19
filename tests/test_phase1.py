"""Phase 1 tests — stdlib unittest, no network."""
from __future__ import annotations

import base64
import json
import tempfile
import unittest
from pathlib import Path

from sqli_recon import cli
from sqli_recon.hints import build_hints
from sqli_recon.inputs import parse_burp_sitemap
from sqli_recon.models import RequestContext
from sqli_recon.points import PointOptions, build_points


def ctx(**kw) -> RequestContext:
    base = dict(id="req_0001", source="burp_sitemap", method="GET",
                url="https://example.com/", headers=[], body=None, content_type=None)
    base.update(kw)
    return RequestContext(**base)


class TestQueryPoints(unittest.TestCase):
    def test_two_query_params(self):
        c = ctx(url="https://example.com/search?q=shoes&page=2")
        pts = [p for p in build_points(c, PointOptions(enable_variants=False))
               if p.position == "query"]
        self.assertEqual(len(pts), 2)
        by_path = {p.param_path: p for p in pts}
        self.assertIn("q", by_path)
        self.assertIn("page", by_path)
        self.assertEqual(by_path["q"].original_value, "shoes")
        self.assertIn("q={{PAYLOAD}}&page=2", by_path["q"].template.url)
        self.assertIn("q=shoes&page={{PAYLOAD}}", by_path["page"].template.url)


class TestExcludeParams(unittest.TestCase):
    def test_exclude_csrf_token_point(self):
        c = ctx(url="https://example.com/search?q=shoes&csrf_token=abc")
        opts = PointOptions(enable_variants=False, exclude_params=["csrf_token"])
        pts = build_points(c, opts)
        qs = [p for p in pts if p.position == "query"]
        self.assertEqual([p.param_path for p in qs], ["q"])
        self.assertIn("csrf_token=abc", qs[0].template.url)
        self.assertFalse(any("csrf_token" in p.param_path for p in pts))


class TestPathPoints(unittest.TestCase):
    def test_mid_path_segment(self):
        c = ctx(url="https://example.com/api/v1/users/42/orders")
        pts = [p for p in build_points(c, PointOptions(enable_variants=False))
               if p.position == "path_segment"]
        seg = [p for p in pts if p.param_path == "path[3]"]
        self.assertEqual(len(seg), 1)
        self.assertEqual(seg[0].original_value, "42")
        self.assertIn("/api/v1/users/{{PAYLOAD}}/orders", seg[0].template.url)

    def test_slug_number(self):
        c = ctx(url="https://example.com/nl/retourneren/faq-6.html")
        pts = [p for p in build_points(c, PointOptions(enable_variants=False))
               if p.param_path.endswith("#num")]
        self.assertEqual(len(pts), 1)
        self.assertEqual(pts[0].original_value, "6")
        self.assertTrue(pts[0].template.url.endswith("/faq-{{PAYLOAD}}.html"))


class TestCookiePoints(unittest.TestCase):
    def test_every_cookie(self):
        c = ctx(headers=[["Cookie", "session=abc; theme=dark; __cf_bm=zzz"]])
        pts = [p for p in build_points(c, PointOptions(enable_variants=False))
               if p.position == "cookie"]
        names = sorted(p.param_path for p in pts)
        self.assertEqual(names, ["cookie:__cf_bm", "cookie:session", "cookie:theme"])
        sess = next(p for p in pts if p.param_path == "cookie:session")
        self.assertIn("session={{PAYLOAD}}; theme=dark; __cf_bm=zzz",
                      sess.template.headers[0][1])
        cf = next(p for p in pts if p.param_path == "cookie:__cf_bm")
        self.assertIn("infra_cookie", cf.tags)


class TestHeaderPoints(unittest.TestCase):
    def test_observed_headers_and_host(self):
        c = ctx(headers=[
            ["Host", "example.com"],
            ["User-Agent", "Mozilla/5.0"],
            ["Cookie", "a=b"],
            ["Content-Type", "application/json"],
            ["X-Custom", "foo"],
        ])
        pts = build_points(c, PointOptions(enable_variants=False))
        hdr = sorted(p.param_path for p in pts if p.position == "header")
        self.assertEqual(hdr, ["header:User-Agent", "header:X-Custom"])
        self.assertTrue(any(p.position == "host_header" for p in pts))

    def test_header_added(self):
        c = ctx(headers=[["Host", "example.com"]])
        pts = build_points(c, PointOptions(add_headers=["X-Forwarded-For", "X-Real-IP"],
                                           enable_variants=False))
        added = [p for p in pts if p.position == "header_added"]
        self.assertEqual(len(added), 2)
        self.assertTrue(all(p.origin == "header_added" and p.synthetic for p in added))


class TestFormPoints(unittest.TestCase):
    def test_form_fields(self):
        c = ctx(method="POST", url="https://example.com/login",
                headers=[["Content-Type", "application/x-www-form-urlencoded"]],
                content_type="application/x-www-form-urlencoded",
                body="email=a%40b.com&password=secret")
        pts = [p for p in build_points(c, PointOptions(enable_variants=False))
               if p.position == "post_form"]
        self.assertEqual(sorted(p.param_path for p in pts),
                         ["form:email", "form:password"])
        email = next(p for p in pts if p.param_path == "form:email")
        self.assertEqual(email.original_value, "a@b.com")
        self.assertIn("email={{PAYLOAD}}&password=secret", email.template.body)


class TestJsonPoints(unittest.TestCase):
    def test_values_and_keys(self):
        body = json.dumps({"user": {"name": "bob"}, "tags": ["x", "y"], "id": 5})
        c = ctx(method="POST", url="https://example.com/api/user/1",
                headers=[["Content-Type", "application/json"]],
                content_type="application/json", body=body)
        pts = build_points(c, PointOptions(enable_variants=False))
        jv = {p.param_path for p in pts if p.position == "json_value"}
        self.assertTrue({"json:user.name", "json:tags[0]", "json:tags[1]",
                         "json:id"}.issubset(jv))
        jk = {p.param_path for p in pts if p.position == "json_key"}
        self.assertIn("jsonkey:user.name", jk)

        name_pt = next(p for p in pts if p.param_path == "json:user.name")
        self.assertIn('"name":"{{PAYLOAD}}"', name_pt.template.body)

        key_pt = next(p for p in pts if p.param_path == "jsonkey:user")
        self.assertIn('"{{PAYLOAD}}":{"name":"bob"}', key_pt.template.body)


class TestMultipartPoints(unittest.TestCase):
    def test_field_and_filename(self):
        boundary = "----X"
        body = (
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhello\r\n"
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\n"
            f"Content-Type: text/plain\r\n\r\ncontent\r\n"
            f"--{boundary}--\r\n"
        )
        c = ctx(method="POST", url="https://example.com/upload",
                headers=[["Content-Type", f"multipart/form-data; boundary={boundary}"]],
                content_type=f"multipart/form-data; boundary={boundary}", body=body)
        pts = build_points(c, PointOptions(enable_variants=False))
        mp_pts = [p for p in pts if p.position == "multipart"]
        fn_pts = [p for p in pts if p.position == "multipart_filename"]
        self.assertEqual(len(mp_pts), 1)
        self.assertEqual(mp_pts[0].param_path, "multipart:title")
        self.assertIn("{{PAYLOAD}}", mp_pts[0].template.body)
        self.assertEqual(len(fn_pts), 1)
        self.assertEqual(fn_pts[0].original_value, "a.txt")
        self.assertIn('filename="{{PAYLOAD}}"', fn_pts[0].template.body)


class TestXmlPoints(unittest.TestCase):
    def test_text_and_attr(self):
        body = '<root><item id="5"><name>bob</name></item></root>'
        c = ctx(method="POST", url="https://example.com/soap",
                headers=[["Content-Type", "application/xml"]],
                content_type="application/xml", body=body)
        pts = build_points(c, PointOptions(enable_variants=False))
        xt = [p for p in pts if p.position == "xml_text"]
        xa = [p for p in pts if p.position == "xml_attr"]
        self.assertEqual(len(xt), 1)
        self.assertEqual(xt[0].original_value, "bob")
        self.assertIn("<name>{{PAYLOAD}}</name>", xt[0].template.body)
        self.assertEqual(len(xa), 1)
        self.assertEqual(xa[0].original_value, "5")
        self.assertIn('id="{{PAYLOAD}}"', xa[0].template.body)


class TestGraphQLPoints(unittest.TestCase):
    def test_variables_and_inline_args(self):
        q = 'query Foo($id: ID!) { user(id: "abc", first: 10) { name } }'
        body = json.dumps({"query": q, "variables": {"id": "42"}})
        c = ctx(method="POST", url="https://example.com/graphql",
                headers=[["Content-Type", "application/json"]],
                content_type="application/json", body=body)
        pts = build_points(c, PointOptions(enable_variants=False))
        gv = [p for p in pts if p.position == "graphql_var"]
        ga = [p for p in pts if p.position == "graphql_arg"]
        self.assertEqual(len(gv), 1)
        self.assertEqual(gv[0].param_path, "graphql:variables.id")
        self.assertEqual(gv[0].original_value, "42")
        paths = sorted(p.param_path for p in ga)
        self.assertEqual(paths, ["graphql:user.first", "graphql:user.id"])
        id_arg = next(p for p in ga if p.param_path == "graphql:user.id")
        self.assertIn('user(id: {{PAYLOAD}}, first: 10)', id_arg.template.body)


class TestExtraParams(unittest.TestCase):
    def test_custom_params_synthesize_body_for_bodyless_post(self):
        c = ctx(method="POST", url="https://example.com/api/item",
                headers=[["Host", "example.com"]], body=None)
        pts = [p for p in build_points(c, PointOptions(custom_params=["role"],
                                                       enable_variants=False))
               if p.origin == "custom_param"]
        positions = sorted(p.position for p in pts)
        self.assertEqual(positions, ["json_value", "multipart", "post_form",
                                     "query", "xml_text"])

    def test_custom_param_into_existing_json_body(self):
        c = ctx(method="POST", url="https://example.com/api/item",
                headers=[["Content-Type", "application/json"]],
                content_type="application/json", body='{"name":"x"}')
        pts = [p for p in build_points(c, PointOptions(custom_params=["role"],
                                                       enable_variants=False))
               if p.origin == "custom_param" and p.position == "json_value"]
        self.assertEqual(len(pts), 1)
        self.assertIn('"role":"{{PAYLOAD}}"', pts[0].template.body)


class TestVariants(unittest.TestCase):
    def test_content_type_reencode(self):
        c = ctx(method="POST", url="https://example.com/api",
                headers=[["Content-Type", "application/json"]],
                content_type="application/json", body='{"a":"1"}')
        pts = [p for p in build_points(c, PointOptions(enable_variants=True))
               if p.origin == "variant"]
        posset = {p.position for p in pts}
        self.assertTrue({"post_form", "multipart", "xml_text"}.issubset(posset))

    def test_get_method_variant(self):
        c = ctx(method="GET", url="https://example.com/api?id=1")
        pts = [p for p in build_points(c, PointOptions(enable_variants=True))
               if p.origin == "variant"]
        self.assertTrue(any(p.template.method == "POST" for p in pts))
        self.assertTrue(any(p.template.method == "PUT" for p in pts))
        self.assertTrue(any(p.template.method == "PATCH" for p in pts))


class TestHints(unittest.TestCase):
    def test_mssql_hint(self):
        c = ctx(response_status=200,
                response_headers=[["X-Powered-By", "ASP.NET"], ["Server", "Microsoft-IIS"]])
        hints = build_hints([c])
        self.assertEqual(hints["order"][0], "mssql")
        self.assertTrue(hints["evidence"])


class TestBurpSitemap(unittest.TestCase):
    def test_parse_request_response(self):
        raw_req = (b"POST /login?next=1 HTTP/1.1\r\nHost: example.com\r\n"
                   b"Cookie: sid=abc\r\nContent-Type: application/json\r\n\r\n"
                   b'{"u":"bob"}')
        raw_resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}"
        xml = (
            "<items><item>"
            "<url>https://example.com/login?next=1</url>"
            "<method>POST</method>"
            "<status>200</status>"
            f'<request base64="true">{base64.b64encode(raw_req).decode()}</request>'
            f'<response base64="true">{base64.b64encode(raw_resp).decode()}</response>'
            "</item></items>"
        )
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as td:
            f = Path(td) / "sitemap.xml"
            f.write_text(xml)
            ctxs = parse_burp_sitemap(f)
        self.assertEqual(len(ctxs), 1)
        c = ctxs[0]
        self.assertEqual(c.method, "POST")
        self.assertEqual(c.url, "https://example.com/login?next=1")
        self.assertEqual(c.body, '{"u":"bob"}')
        self.assertEqual(c.content_type, "application/json")
        self.assertEqual(c.response_status, 200)
        self.assertEqual(c.response_headers[0][0], "Content-Type")


class TestCli(unittest.TestCase):
    def test_points_command(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as td:
            urls = Path(td) / "urls.txt"
            urls.write_text("https://example.com/search?q=shoes\n")
            out = Path(td) / "out"
            rc = cli.main(["points", "--urls", str(urls), "--out-dir", str(out),
                           "--no-wordlist", "--no-variants"])
            self.assertEqual(rc, 0)
            self.assertTrue((out / "points.jsonl").exists())
            self.assertTrue((out / "points.md").exists())
            lines = (out / "points.jsonl").read_text().splitlines()
            self.assertGreater(len(lines), 0)
            rec = json.loads(lines[0])
            self.assertIn("template", rec)


if __name__ == "__main__":
    unittest.main()
