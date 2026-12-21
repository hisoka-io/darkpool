import root from "../../eslint.config.js";

export default [
  ...root,
  { files: ["road/**"], rules: { "no-console": "off" } },
];
