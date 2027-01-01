"""Synthetic-only update review tests; no actual HTTP, browser, or package install."""
import contextlib,copy,hashlib,importlib.util,io,json,sys,unittest
from pathlib import Path
from unittest.mock import patch,Mock
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("xenolink_update_check",ROOT/"update_check.py")
u=importlib.util.module_from_spec(spec);spec.loader.exec_module(u)
TAG="v0.6.6"
PACKAGE_DIGEST="ab"*32
SUMS=(PACKAGE_DIGEST+"  "+u.MAC_CLI_ASSET+"\n").encode()
SUMS_DIGEST=hashlib.sha256(SUMS).hexdigest()
def asset(tag,name,digest,size):
 return {"name":name,"state":"uploaded","digest":"sha256:"+digest,"size":size,
         "browser_download_url":u.URL+"/releases/download/"+tag+"/"+name}
def release(tag=TAG):
 return {"tag_name":tag,"draft":False,"prerelease":False,"assets":[asset(tag,u.MAC_CLI_ASSET,PACKAGE_DIGEST,700000),asset(tag,u.CHECKSUM_ASSET,SUMS_DIGEST,len(SUMS))]}
def observe(releases,raw=SUMS,check=False,approved=True):
 stream=io.StringIO()
 with patch.object(u,"_read_mac_checksum",return_value=raw) as fetch,patch.object(u,"approve",return_value=approved) as approve,patch.object(u.webbrowser,"open") as browse,contextlib.redirect_stdout(stream):
  u.review_mac_package(releases,check)
 return stream.getvalue(),fetch,approve,browse
class Review(unittest.TestCase):
 def test_check_only(self):
  text,fetch,approve,browse=observe([release()],check=True)
  self.assertIn(PACKAGE_DIGEST,text);self.assertIn("does not download or install",text)
  fetch.assert_called_once_with(release()["assets"][1]["browser_download_url"],len(SUMS))
  approve.assert_not_called();browse.assert_not_called()
 def test_explicit_review_only(self):
  _,fetch,approve,browse=observe([release()])
  fetch.assert_called_once();approve.assert_called_once()
  browse.assert_called_once_with(u.URL+"/releases/tag/"+TAG)
 def test_decline(self):
  _,fetch,approve,browse=observe([release()],approved=False)
  fetch.assert_called_once();approve.assert_called_once();browse.assert_not_called()
 def test_current_prerelease_and_draft_not_offered(self):
  earlier=release("v0.6.5");draft=release("v9.9.9");draft["draft"]=True
  prerelease=release("v9.9.8");prerelease["prerelease"]=True
  malformed=release("v01.2.3")
  text,fetch,approve,browse=observe([earlier,draft,prerelease,malformed])
  self.assertIn("no newer stable release",text)
  fetch.assert_not_called();approve.assert_not_called();browse.assert_not_called()
 def test_newest_missing_no_fallback(self):
  newer=release("v0.6.7");newer["assets"].pop(0)
  text,fetch,approve,browse=observe([release(),newer])
  self.assertIn("v0.6.7: no verified",text);fetch.assert_not_called();approve.assert_not_called();browse.assert_not_called()
 def test_metadata_fail_closed(self):
  for kind in ("missing-sums","duplicate","wrong-name","wrong-url","wrong-tag-url","draft-state","wrong-size-type","oversize","digest-missing","digest-invalid","test-only-name"):
   with self.subTest(kind=kind):
    row=release();a=row["assets"][0]
    if kind=="missing-sums":row["assets"].pop()
    elif kind=="duplicate":row["assets"].append(copy.deepcopy(a))
    elif kind=="wrong-name":a["name"]="xenolink-cli-windows-x86_64.zip"
    elif kind=="wrong-url":a["browser_download_url"]="https://example.invalid/archive"
    elif kind=="wrong-tag-url":a["browser_download_url"]=a["browser_download_url"].replace(TAG,"v0.6.5")
    elif kind=="draft-state":a["state"]="new"
    elif kind=="wrong-size-type":a["size"]=True
    elif kind=="oversize":a["size"]=u.MAX_MAC_CLI_BYTES+1
    elif kind=="digest-missing":a.pop("digest")
    elif kind=="digest-invalid":a["digest"]="sha256:not-a-digest"
    else:a["name"]="xenolink-cli-macos-arm64-test.tar.gz"
    text,fetch,approve,browse=observe([row]);self.assertIn("no verified",text)
    fetch.assert_not_called();approve.assert_not_called();browse.assert_not_called()
 def test_checksum_file_bytes_and_matching_entry(self):
  cases=[(SUMS+b"x",False),(b"x"*len(SUMS),False),
         ((("cd"*32)+"  "+u.MAC_CLI_ASSET+"\n").encode(),True),
         (SUMS+SUMS,True),((PACKAGE_DIGEST+"  wrong.tar.gz\n").encode(),True)]
  for raw,reseal in cases:
   with self.subTest(raw=raw[:35],reseal=reseal):
    row=release()
    if reseal:row["assets"][1]=asset(TAG,u.CHECKSUM_ASSET,hashlib.sha256(raw).hexdigest(),len(raw))
    text,fetch,approve,browse=observe([row],raw)
    self.assertIn("no verified",text);fetch.assert_called_once();approve.assert_not_called();browse.assert_not_called()
 def test_ambiguous_or_malformed_release_list(self):
  for rows in ([release(),release()],{},[None]):
   with self.subTest(rows=rows):
    with patch.object(u.webbrowser,"open") as browse, self.assertRaises(ValueError):
     u.review_mac_package(rows,False)
    browse.assert_not_called()
 def test_checksum_fetch_is_size_bounded_and_final_url_checked(self):
  url=release()["assets"][1]["browser_download_url"]
  response=Mock();response.geturl.return_value="https://release-assets.githubusercontent.com/fixture"
  response.read.return_value=SUMS
  opener=Mock();opener.open.return_value.__enter__=Mock(return_value=response);opener.open.return_value.__exit__=Mock(return_value=False)
  with patch.object(u.urllib.request,"build_opener",return_value=opener):
   self.assertEqual(u._read_mac_checksum(url,len(SUMS)),SUMS)
   response.read.assert_called_once_with(len(SUMS)+1)
   self.assertEqual(opener.open.call_args.args[0].full_url,url)
   response.geturl.return_value="https://example.invalid/checksum"
   with self.assertRaises(ValueError):u._read_mac_checksum(url,len(SUMS))
  self.assertFalse(u._checksum_url_ok("http://github.com/path"))
  self.assertFalse(u._checksum_url_ok("https://github.com.example.invalid/path"))
  self.assertFalse(u._checksum_url_ok("https://github.com@example.invalid/path"))
  handler=u._ChecksumRedirect()
  with self.assertRaises(ValueError):handler.redirect_request(None,None,302,"",{},"https://example.invalid/checksum")
 def test_network_failure_never_offers(self):
  stream=io.StringIO()
  with patch.object(u,"_read_mac_checksum",side_effect=OSError("synthetic failure")),patch.object(u,"approve") as approve,patch.object(u.webbrowser,"open") as browse,contextlib.redirect_stdout(stream):
   u.review_mac_package([release()],False)
  self.assertIn("no verified",stream.getvalue());approve.assert_not_called();browse.assert_not_called()
 def test_platform_dispatch_no_real_http(self):
  class Response:
   def __enter__(self):return self
   def __exit__(self,*a):return False
   def read(self,n):return json.dumps([release()]).encode()
  for arch,called in (("arm64",True),("x86_64",False)):
   with self.subTest(arch=arch),patch.object(u.platform,"system",return_value="Darwin"),patch.object(u.platform,"machine",return_value=arch),patch.object(u.urllib.request,"urlopen",return_value=Response()),patch.object(u,"review_mac_package") as review,patch.object(u.webbrowser,"open") as browse:
    u.update_package(True)
    self.assertEqual(review.called,called);browse.assert_not_called()
 def test_other_platform_legacy_review(self):
  class Response:
   def __enter__(self):return self
   def __exit__(self,*a):return False
   def read(self,n):return json.dumps([release()]).encode()
  with patch.object(u.platform,"system",return_value="Linux"),patch.object(u.urllib.request,"urlopen",return_value=Response()),patch.object(u,"review_mac_package") as review,patch.object(u,"approve",return_value=True),patch.object(u.webbrowser,"open") as browse:
   u.update_package(False)
   review.assert_not_called();browse.assert_called_once_with(u.URL+"/releases/tag/"+TAG)
if __name__=="__main__":unittest.main(verbosity=2)
