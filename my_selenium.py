from time import sleep
import ddddocr
from selenium import webdriver
import base64
from selenium.webdriver.common.by import By
import os
import datetime
import zipfile
from conf import *

HOST_PLACEHOLDER = 'HOST_PLACEHOLDER'
BASE_URL = 'https://' + HOST_PLACEHOLDER


def login(browser):
    browser.get(url_login_api)
    sleep(3)
    src = browser.find_element(By.XPATH, '/html/body/div/div/div/div/div[2]/div/div[2]/div/div[1]/form/div[3]/div/div/div/span/span[2]/img')
    sleep(1)
    src = src.get_attribute('src')  # 获取当前验证码图片链接
    img = src.split(",")[-1]  # 删除前面的 “data:image/jpeg;base64,”
    img = img.replace("%0A", '\n')  # 将"%0A"替换为换行符
    image = base64.b64decode(img)
    with open("code/code.jpg", 'wb') as f:
        f.write(image)

    ocr = ddddocr.DdddOcr(show_ad=False)
    with open("code/code.jpg", 'rb') as f:
        img_bytes = f.read()

    code = ocr.classification(img_bytes)

    browser.find_element(By.ID, "login_username").send_keys(username)
    browser.find_element(By.ID, "login_password").send_keys(passwd)
    browser.find_element(By.ID, "login_code").send_keys(code)

    browser.find_element(By.XPATH, '//*[@id="login"]/button').click()  # 点击登录按钮


def getdump(browser):
    url1 = BASE_URL + '/atkmonitoring/atkip'
    url2 = BASE_URL + '/outgoing/domain'

    browser.get(url1)
    sleep(5)
    #print(browser.page_source)
    browser.find_element(By.XPATH, '//*[@id="root"]/div/div/div/div/section/div/main/div/div[2]/div/div/div/div/div[2]/div[1]/div/div/button[1]').click()   # 点击导出
    sleep(30)
    browser.get(url2)
    sleep(5)
    browser.find_element(By.XPATH, '/html/body/div[1]/div/div/div/div/section/div/main/div/div[2]/div/div/div/div/div[2]/div[1]/div/div/button[1]').click()
    sleep(30)

    print('\nok')


def rename():
    today = datetime.date.today()
    day = str(today)

    old_name1 = '/root/csv_dump/csv/Attack_IP_log_1.csv'
    new_name1 = '/root/csv_dump/csv/Attack_IP_log_'+day+'.csv'

    old_name2 = '/root/csv_dump/csv/outgoing_domain_1.csv'
    new_name2 = '/root/csv_dump/csv/outgoing_domain_'+day+'.csv'

    os.rename(old_name1,new_name1)
    os.rename(old_name2,new_name2)


def unziplog():
    zip1 = csv_dump_path + 'Attack_IP_log.zip'
    zip2 = csv_dump_path + 'outgoing_domain.zip'
    #save_path = '/root/csv_dump/csv/'

    zip_file = zipfile.ZipFile(zip1)
    zip_extract = zip_file.extractall()

    zip_file = zipfile.ZipFile(zip2)
    zip_extract = zip_file.extractall()



options = webdriver.ChromeOptions()
options.binary_location = r"/root/chrome-linux64/chrome"
options.add_argument('--headless')
options.add_argument('--no-sandbox')
options.add_argument('--disable-gpu')
options.add_argument('--disable-dev-shm-usage')
options.add_argument('--ignore-certificate-errors')

options.add_argument("--incognito")  # 配置隐私模式
# options.add_argument("--headless=new")
# prefs = {
# 	"profile.managed_default_content_settings.images": 2,  # 禁止加载图片
# 	#'download.default_directory': '/root/csv_dump/csv/',  # 设置默认下载路径
# 	'download.default_directory': os.getcwd(),  # 设置默认下载路径
# 	"profile.default_content_setting_values.automatic_downloads": 1,  # 允许多文件下载
#     'profile.default_content_settings.popups': 0,
#
#      'download.prompt_for_download': False,
#      'download.directory_upgrade': True,
#      'safebrowsing.enabled': False,
#      'safebrowsing.disable_download_protection': True
# }


prefs = {'profile.default_content_settings.popups': 0, 'download.default_directory': '/root/csv_dump/csv/'}
options.add_experimental_option("prefs", prefs)


# driver = webdriver.Chrome(executable_path="/usr/local/bin/chromedriver", options=options)
driver = webdriver.Chrome(options=options)

driver.implicitly_wait(5)

login(driver)
print(driver.page_source)
sleep(3)
getdump(driver)

driver.quit()
unziplog()
rename()
