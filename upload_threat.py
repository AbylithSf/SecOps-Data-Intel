import json
import random
import string
import requests
from requests_toolbelt import MultipartEncoder

ip = 'HOST_PLACEHOLDER'
uname = ''
pwd = ''
knowledge_id = ''

def login():  # 登录
    url = 'http://'+ ip + '/api/v1/auths/signin'
    Headers = {
        "Accept": "*/*",
        "Accept-Encoding": "gzip, deflate, br, zstd",
        "Accept-Language": "zh-CN,zh;q=0.9",
        "Connection": "keep-alive",
        "Content-Type": "application/json",
        "DNT": '1',
        "Host": ip,
        "Origin": "http://" + ip,
        "Referer": "http://" + ip + "/auth",
        "Sec-Fetch-Dest": "empty",
        "Sec-Fetch-Mode": "cors",
        "Sec-Fetch-Site": "same-origin",
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/109.0.5414.75 Safari/537.36",
        "Sec-Ch-Ua": "Chromium;v=&quot109&quot, &quotNot_A Brand&quot;v=&quot99&quot",
        "Sec-Ch-Ua-Mobile": "?0",
        "Sec-Ch-Ua-Platform": "&quotWindows&quot"
    }
    data = {
        "email": uname,
        "password": pwd
    }
    response = requests.post(url, json=data, headers=Headers, verify=False)
    response.encoding = response.apparent_encoding

    res = json.loads(response.text)
    token = res.get('token')

    print("用户 " + uname + " 登录成功！\ntoken=" + token)
    return token


def uploadfile(token,knowledge_id,filename,filepath):   # 上传文件(token，知识库ID,文件名，文件路径)
    url = 'http://'+ ip + '/api/v1/files/'
    boundary = "----WebKitFormBoundary" + ''.join(random.choice(string.ascii_letters + string.digits) for i in range(16))
    Headers = {
        "Accept": "application/json",
        "Accept-Encoding": "gzip, deflate, br, zstd",
        "Accept-Language": "zh-CN,zh;q=0.9",
        "Connection": "keep-alive",
        "Content-Type": "multipart/form-data; boundary=" + boundary,
        "Cookie": "token=" + token,
        "DNT": '1',
        "Host": ip,
        "Origin": "http://" + ip,
        "Referer": "http://" + ip + "/workspace/knowledge/" + knowledge_id,
        "Sec-Fetch-Dest": "empty",
        "Sec-Fetch-Mode": "cors",
        "Sec-Fetch-Site": "same-origin",
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/109.0.5414.75 Safari/537.36",
        "authorization": "Bearer " + token,
        "Sec-Ch-Ua": "Chromium;v=&quot109&quot, &quotNot_A Brand&quot;v=&quot99&quot",
        "Sec-Ch-Ua-Mobile": "?0",
        "Sec-Ch-Ua-Platform": "&quotWindows&quot"
    }
    data = MultipartEncoder(fields = {'file': (filename, open(filepath, 'rb'), 'text/plain;application/json')},boundary=boundary)
    response = requests.post(url, data=data, headers=Headers, verify=False)
    response.encoding = response.apparent_encoding

    res = json.loads(response.text)
    file_id = res.get('id')
    print('file_id='+file_id)
    print(res)
    return file_id


def addfile(knowledge_id,token,file_id):
    url = 'http://'+ ip + '/api/v1/knowledge/' + knowledge_id + '/file/add'
    Headers = {
        "Accept": "application/json",
        "Accept-Encoding": "gzip, deflate, br, zstd",
        "Accept-Language": "zh-CN,zh;q=0.9",
        "Connection": "keep-alive",
        "Content-Type": "application/json",
        "Cookie": "token=" + token,
        "DNT": '1',
        "Host": ip,
        "Origin": "http://" + ip,
        "Referer": "http://" + ip + "/workspace/knowledge/" + knowledge_id,
        "Sec-Fetch-Dest": "empty",
        "Sec-Fetch-Mode": "cors",
        "Sec-Fetch-Site": "same-origin",
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/109.0.5414.75 Safari/537.36",
        "authorization": "Bearer " + token,
        "Sec-Ch-Ua": "Chromium;v=&quot109&quot, &quotNot_A Brand&quot;v=&quot99&quot",
        "Sec-Ch-Ua-Mobile": "?0",
        "Sec-Ch-Ua-Platform": "&quotWindows&quot"
    }
    data = {
        "file_id": file_id
    }
    response = requests.post(url, json=data, headers=Headers, verify=False)
    response.encoding = response.apparent_encoding

    res = json.loads(response.text)
    print(res)
    print('uploaded!')

token = login()
filename = '2023-12-24-top5000攻击IP情报.json'
filepath = '2023-12-24-top5000攻击IP情报.json'
file_id = uploadfile(token,knowledge_id,filename,filepath)
# file_id = 'aa07cf8d-7cc6-4659-8f2c-1b7f458d059a'
addfile(knowledge_id, token, file_id)
