import requests


def test_sql_injection(url):
    payload = "' OR 1=1 --"
    test_url = f"{url}?id={payload}"
    response = requests.get(test_url)

    # Check if the response indicates an SQL injection vulnerability
    if "error" in response.text or "SQL" in response.text:
        return True
    return False
