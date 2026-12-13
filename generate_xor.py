#!/usr/bin/env python3

def xor_encode(string, key=0x5A):
    result = []
    for i, char in enumerate(string):
        encoded = ord(char) ^ key ^ ((i * 7) & 0xFF)
        result.append(encoded)
    return result

# New VPS URL
url = "http://138.249.138.78:9009"
config_url = "http://138.249.138.78:9009/config"

# Encode URLs
base_enc = xor_encode(url)
config_enc = xor_encode(config_url)

print("// XOR-encoded \"%s\" (key = 0x5A)" % url)
print("static inline NSString *ZXServerBaseURL(void) {")
print("    static const uint8_t enc[] = {")
print("        " + ", ".join(["0x%02x" % b for b in base_enc])
)
print("    };")
print("    return ZXDeobf(enc, sizeof(enc), 0x5A);")
print("}")
print()

print("// XOR-encoded \"%s\" (key = 0x5A)" % config_url)
print("static inline NSString *ZXServerConfigURL(void) {")
print("    static const uint8_t enc[] = {")
print("        " + ", ".join(["0x%02x" % b for b in config_enc])
)
print("    };")
print("    return ZXDeobf(enc, sizeof(enc), 0x5A);")
print("}")
