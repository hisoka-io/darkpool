import root from "../../eslint.config.js";

export default [
  ...root,
  { files: ["scripts/**"], rules: { "no-console": "off" } },
];
