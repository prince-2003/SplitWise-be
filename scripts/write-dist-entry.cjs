// Keeps the legacy entry point dist/index.js working (hosts configured with
// `node dist/index.js`) now that tsc emits the server to dist/src/index.js.
const fs = require('fs');
const path = require('path');
fs.writeFileSync(
  path.join(__dirname, '..', 'dist', 'index.js'),
  "require('module-alias/register');\nrequire('./src/index.js');\n",
);
