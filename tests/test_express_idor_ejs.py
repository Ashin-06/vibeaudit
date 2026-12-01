from vibeaudit.scanner import scan

HANDLER = """
module.exports.search = function (req, res) {
  db.Product.findAll().then(products => {
    res.render('app/products', { output: { products: products, searchTerm: req.body.name } })
  })
}
module.exports.editSubmit = function (req, res) {
  db.User.find({ where: { 'id': req.body.id } }).then(user => {
    user.email = req.body.email
    user.save()
  })
}
"""
ROUTES = """
const router = require('express').Router()
const h = require('../core/handler')
router.post('/search', isAuthenticated, h.search)
router.post('/useredit', isAuthenticated, h.editSubmit)
module.exports = router
"""


def _scan(tmp_path, tpl, owner_check=""):
    (tmp_path / "core").mkdir()
    (tmp_path / "routes").mkdir()
    (tmp_path / "views/app").mkdir(parents=True)
    (tmp_path / "package.json").write_text('{"dependencies": {"express": "4"}}')
    body = HANDLER.replace("user.save()", owner_check + "user.save()")
    (tmp_path / "core/handler.js").write_text(body)
    (tmp_path / "routes/app.js").write_text(ROUTES)
    (tmp_path / "views/app/products.ejs").write_text(tpl)
    return scan(tmp_path).findings


def test_reflected_value_printed_raw_in_ejs(tmp_path):
    found = _scan(tmp_path, "<p>search: <%- output.searchTerm %></p>\n<td><%- output.products[0].name %></td>\n")
    xss = [f for f in found if f.rule_id == "FE001" and f.file == "views/app/products.ejs"]
    assert [f.line for f in xss] == [1]


def test_escaped_ejs_output_is_fine(tmp_path):
    found = _scan(tmp_path, "<p>search: <%= output.searchTerm %></p>\n")
    assert not [f for f in found if f.rule_id == "FE001" and f.file.endswith(".ejs")]


def test_update_by_body_id_is_idor(tmp_path):
    found = _scan(tmp_path, "")
    assert any(f.rule_id == "AUTH003" and "request body" in f.message for f in found)


def test_owner_comparison_clears_idor(tmp_path):
    found = _scan(tmp_path, "", "if (req.body.id !== req.user.id) return res.sendStatus(403)\n    ")
    assert not any(f.rule_id == "AUTH003" and "request body" in f.message for f in found)
