{
  "targets": [
    {
      "target_name": "openssl_native",
      "sources": [
        "src/binding.cpp",
        "src/hash.cpp",
        "src/cipher.cpp",
        "src/asymmetric.cpp",
        "src/hmac.cpp",
        "src/random.cpp",
        "src/certificate.cpp",
        "src/ssl.cpp",
        "src/utils.cpp"
      ],
      "include_dirs": [
        "<!@(node -p \"require('node-addon-api').include\")",
        "/usr/local/opt/openssl@3/include",
        "/opt/homebrew/opt/openssl@3/include"
      ],
      "libraries": [
        "-L/usr/local/opt/openssl@3/lib",
        "-L/opt/homebrew/opt/openssl@3/lib",
        "-lssl",
        "-lcrypto"
      ],
      "cflags!": [ "-fno-exceptions" ],
      "cflags_cc!": [ "-fno-exceptions" ],
      "xcode_settings": {
        "GCC_ENABLE_CPP_EXCEPTIONS": "YES",
        "CLANG_CXX_LIBRARY": "libc++",
        "MACOSX_DEPLOYMENT_TARGET": "10.15"
      },
      "msvs_settings": {
        "VCCLCompilerTool": { "ExceptionHandling": 1 }
      },
      "defines": [ "NAPI_DISABLE_CPP_EXCEPTIONS" ]
    }
  ]
}
