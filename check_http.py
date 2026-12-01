import requests
print('Fetching http://192.168.0.1')
try:
    resp = requests.get('http://192.168.0.1', timeout=5)
    print('Status:', resp.status_code)
    print('Headers:', resp.headers)
except Exception as e:
    print('Error:', e)
