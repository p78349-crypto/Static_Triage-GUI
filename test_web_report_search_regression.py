import json
import shutil
import subprocess
import unittest

from web_report_search import (
    build_index_search_section,
    extract_part_search_entries,
)


class WebSearchRegressionTests(unittest.TestCase):
    def test_indexes_the_complete_plain_text(self):
        text = "a" * 250 + "<literal>needle"
        entries = extract_part_search_entries("part.html", [(1, text)])
        self.assertEqual(entries[0]["t"], text)

    @unittest.skipUnless(shutil.which("node"), "Node.js is unavailable")
    def test_pagination_long_line_and_encoded_links(self):
        entries = [
            {"p": "report#1_part.html", "l": i, "t": "hit " + str(i)}
            for i in range(1, 206)
        ]
        entries.append({
            "p": "report#1_part.html",
            "l": 206,
            "t": "a" * 250 + "needle",
        })
        markup = build_index_search_section(entries)
        script = markup.split("<script>", 1)[1].split("</script>", 1)[0]
        harness = r"""
const vm = require('vm');
const elements = {};
function el(id) {
  return elements[id] ||= {
    value: '', innerHTML: '', textContent: '', disabled: false,
    addEventListener(name, fn) { this[name] = fn; }
  };
}
const document = {getElementById: el};
vm.runInNewContext(SCRIPT, {document, encodeURIComponent});
el('gSearch').value = 'hit';
el('gSearch').input.call(el('gSearch'));
if (!el('gResults').innerHTML.includes('report%231_part.html')) throw Error('url');
el('gNext').click();
if (!el('gResults').innerHTML.includes('hit 205')) throw Error('page');
el('gSearch').value = 'needle';
el('gSearch').input.call(el('gSearch'));
if (!el('gResults').innerHTML.includes('206')) throw Error('long line');
"""
        harness = harness.replace("SCRIPT", json.dumps(script))
        subprocess.run(["node", "-e", harness], check=True, capture_output=True)


if __name__ == "__main__":
    unittest.main()
