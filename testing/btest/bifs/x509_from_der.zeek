# @TEST-DOC: Test the x509_from_der bif.

# @TEST-EXEC: zeek -b %INPUT
# @TEST-EXEC: btest-diff-remove-abspath .stderr

event zeek_init()
    {
        x509_from_der("not a der certificate");
    }