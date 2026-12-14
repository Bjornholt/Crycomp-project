import abdp15
import als16


BLOOD_TYPES = ("O-", "O+", "A-", "A+", "B-", "B+", "AB-", "AB+")


def compatible(donor, recipient):
    donor_abo, donor_rh = donor[:-1], donor[-1]
    recipient_abo, recipient_rh = recipient[:-1], recipient[-1]
    return (
        (recipient_abo == "AB" or donor_abo == "O" or donor_abo == recipient_abo)
        and (donor_rh == "-" or recipient_rh == "+")
    )


def one_hot(index):
    return [int(i == index) for i in range(len(BLOOD_TYPES))]


def check_scheme(name, public_key, master_key, keygen, encrypt, decrypt):
    passed = 0
    for donor_index, donor in enumerate(BLOOD_TYPES):
        ciphertext = encrypt(public_key, one_hot(donor_index))
        for recipient in BLOOD_TYPES:
            y = [int(compatible(source, recipient)) for source in BLOOD_TYPES]
            function_key = keygen(master_key, y, public_key)
            result = decrypt(public_key, y, function_key, ciphertext)
            expected = int(compatible(donor, recipient))
            assert result == expected, f"{name}: {donor} to {recipient} gave {result}"
            passed += 1
    print(f"{name}: {passed} donor-recipient pairs passed")


def main():
    abdp_public, abdp_master = abdp15.setup(length=8, bits=128)
    als_public, als_master = als16.setup(length=8, security_bits=128, prime_bits=128)

    check_scheme(
        "ABDP15", abdp_public, abdp_master,
        lambda master, y, public: abdp15.keygen(master, y, public[1]),
        abdp15.encrypt,
        lambda public, y, key, ciphertext: abdp15.decrypt(public, y, key, ciphertext, 1),
    )
    check_scheme(
        "ALS16", als_public, als_master,
        lambda master, y, _public: als16.keygen(master, y),
        als16.encrypt,
        als16.decrypt,
    )


if __name__ == "__main__":
    main()
