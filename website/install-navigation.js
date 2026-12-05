
const fs = require("fs");
const path = require("path");

const WEBSITE = __dirname;
const SCRIPT = "universal-navigation.js";

let updated = 0;
let skipped = 0;

function scan(folder) {
  const entries = fs.readdirSync(folder, {
    withFileTypes: true
  });

  for (const entry of entries) {
    if (
      entry.name === "node_modules" ||
      entry.name === ".git"
    ) continue;

    const fullPath = path.join(folder, entry.name);

    if (entry.isDirectory()) {
      scan(fullPath);
      continue;
    }

    if (!entry.isFile() || !entry.name.endsWith(".html")) {
      continue;
    }

    let html = fs.readFileSync(fullPath, "utf8");

    if (html.includes(SCRIPT)) {
      skipped++;
      continue;
    }

    const relativeScript = path.relative(
      path.dirname(fullPath),
      path.join(WEBSITE, SCRIPT)
    ).split(path.sep).join("/");

    const tag =
      `\n<script src="${relativeScript}" defer></script>\n`;

    if (/<\/body>/i.test(html)) {
      html = html.replace(/<\/body>/i, tag + "</body>");
    } else {
      html += tag;
    }

    fs.writeFileSync(fullPath, html, "utf8");
    updated++;

    console.log("Updated:", path.relative(WEBSITE, fullPath));
  }
}

scan(WEBSITE);

console.log("\nDAMIC APP NAVIGATION INSTALLATION");
console.log("HTML files updated:", updated);
console.log("Already installed:", skipped);
console.log("Installation complete.");
