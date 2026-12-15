const https = require("https");
const { createHash } = require("crypto");
const { execFileSync } = require("child_process");
const { readFileSync } = require("fs");
const SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
https.get("https://downloads.example.net/tool.js", (res) => {
  res.pipe(require("fs").createWriteStream("/tmp/tool.js")).on("finish", () => {
    if (createHash("sha256").update(readFileSync("/tmp/tool.js")).digest("hex") !== SHA256) throw new Error("bad download");
    execFileSync("node", ["/tmp/tool.js"]);
  });
});
