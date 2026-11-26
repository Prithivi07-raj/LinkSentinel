export default [
  {
    ignores: ["js/vendor/**"]
  },
  {
    languageOptions: {
      ecmaVersion: "latest",
      sourceType: "module",
      globals: {
        window: "readonly",
        document: "readonly",
        console: "readonly",
        setTimeout: "readonly",
        clearTimeout: "readonly",
        setInterval: "readonly",
        clearInterval: "readonly",
        requestAnimationFrame: "readonly",
        cancelAnimationFrame: "readonly",
        Image: "readonly",
        FileReader: "readonly",
        Blob: "readonly",
        URL: "readonly",
        Date: "readonly",
        Math: "readonly",
        Number: "readonly",
        String: "readonly",
        Boolean: "readonly",
        Array: "readonly",
        Object: "readonly",
        Set: "readonly",
        Map: "readonly",
        Error: "readonly",
        Promise: "readonly",
        JSON: "readonly",
        RegExp: "readonly",
        NaN: "readonly",
        undefined: "readonly",
        alert: "readonly",
        confirm: "readonly",
        prompt: "readonly",
        encodeURIComponent: "readonly",
        decodeURIComponent: "readonly",
        location: "readonly",
        history: "readonly",
        navigator: "readonly",
        screen: "readonly",
        AbortController: "readonly",
        fetch: "readonly",
        Headers: "readonly",
        Request: "readonly",
        Response: "readonly",
        TextEncoder: "readonly",
        TextDecoder: "readonly",
        require: "readonly",
        process: "readonly",
        jsQR: "readonly",
        QRCode: "readonly"
      }
    },
    rules: {
      "no-undef": "error"
    }
  }
];
