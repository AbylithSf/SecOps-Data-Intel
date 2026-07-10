from time import sleep
import ddddocr
from selenium import webdriver
import base64
from selenium.webdriver.common.by import By


HOST_PLACEHOLDER = 'HOST_PLACEHOLDER'
BASE_URL = 'https://' + HOST_PLACEHOLDER


def login(browser):
    # 账号密码
    username_k01saas = ''
    passwd_k01saas = ''

    # 登录url
    loginurl = BASE_URL + '/#/login'
    # 首页url
    url_index = BASE_URL + '/#/home'
    browser.get(loginurl)

    while True:
        src = browser.find_element(By.XPATH,
                                   '//*[@id="febs"]/div/div[1]/div/div[3]/form/div[2]/div[3]/div/div/span/div/span/span[2]/div/img')
        sleep(1)
        src = src.get_attribute('src')  # 获取当前验证码图片链接
        img = src.split(",")[-1]  # 删除前面的 “data:image/jpeg;base64,”
        img = img.replace("%0A", '\n')  # 将"%0A"替换为换行符
        image = base64.b64decode(img)
        with open("code/code2.jpg", 'wb') as f:
            f.write(image)

        ocr = ddddocr.DdddOcr(show_ad=False)
        with open("code/code2.jpg", 'rb') as f:
            img_bytes = f.read()

        code = ocr.classification(img_bytes)

        browser.find_element(By.ID, "name").send_keys(username_k01saas)
        browser.find_element(By.ID, "password").send_keys(passwd_k01saas)
        browser.find_element(By.ID, "codeVerify").send_keys(code)

        browser.find_element(By.XPATH,
                             '//*[@id="febs"]/div/div[1]/div/div[3]/form/div[3]/div/div/span/button').click()  # 点击登录按钮
        sleep(2)
        if browser.current_url == url_index:
            break
        else:
            browser.refresh()  # 刷新
            sleep(3)


def getdump(browser):
    url1 = BASE_URL + '/#/intelligenceFactory/attackRelated'  # 攻击日志
    url2 = BASE_URL + '/#/intelligenceFactory/externalRelated'  # 外联日志

    # 导出攻击报表（全）
    browser.get(url1)
    sleep(5)
    browser.find_element(By.XPATH,
                         '//*[@id="febs"]/section/section/main/div/div/div/div[2]/div/div/div[2]/div[1]/div[2]/span').click()  # 展开
    browser.find_element(By.XPATH,
                         '//*[@id="febs"]/section/section/main/div/div/div/div[2]/div/div/div[2]/div[1]/div[1]/div[1]/div/div[2]/div[2]/div/span[2]/span/span').click()  # 昨天
    browser.find_element(By.XPATH,
                         '//*[@id="febs"]/section/section/main/div/div/div/div[2]/div/div/div[2]/div[1]/div[1]/div[9]/div/div[2]/div[1]/span').click()  # 白名单
    browser.find_element(By.XPATH,
                         '//*[@id="febs"]/section/section/main/div/div/div/div[2]/div/div/div[2]/div[2]/button').click()  # 点击导出
    sleep(20)

    # 导出外联报表
    browser.get(url2)
    sleep(5)
    browser.find_element(By.XPATH,
                         '//*[@id="febs"]/section/section/main/div/div/div/div[2]/div/div/div[2]/div[1]/div[2]/span').click()  # 展开
    browser.find_element(By.XPATH,
                         '//*[@id="febs"]/section/section/main/div/div/div/div[2]/div/div/div[2]/div[1]/div[1]/div[1]/div/div[2]/div[2]/div/span[2]/span/span').click()  # 昨天
    browser.find_element(By.XPATH,
                         '//*[@id="febs"]/section/section/main/div/div/div/div[2]/div/div/div[2]/div[1]/div[1]/div[12]/div/div[2]/div[1]/span').click()  # 全部
    browser.find_element(By.XPATH,
                         '//*[@id="febs"]/section/section/main/div/div/div/div[2]/div/div/div[2]/div[2]/button').click()  # 点击导出
    sleep(20)

    # 导出攻击报表（不含白名单）
    browser.get(url1)
    sleep(5)
    browser.find_element(By.XPATH,
                         '//*[@id="febs"]/section/section/main/div/div/div/div[2]/div/div/div[2]/div[1]/div[1]/div[1]/div/div[2]/div[2]/div/span[2]/span/span').click()  # 昨天
    browser.find_element(By.XPATH,
                         '//*[@id="febs"]/section/section/main/div/div/div/div[2]/div/div/div[2]/div[2]/button').click()  # 点击导出
    sleep(200)
    print('\nok')


def download(browser):
    url = BASE_URL + '/#/exportOffLine/relatedExport'  # 下载报表页面

    # 下载两个报表
    browser.get(url)
    sleep(5)
    browser.find_element(By.XPATH,
                         '//*[@id="febs"]/section/section/main/div/div/div/div[2]/div/div/div[2]/div[2]/div/div/div/div/div[2]/div/div/table/tbody/tr[1]/td/span[1]').click()  # 下载1
    sleep(200)
    # browser.refresh()  # 刷新
    sleep(5)
    browser.find_element(By.XPATH,
                         '//*[@id="febs"]/section/section/main/div/div/div/div[2]/div/div/div[2]/div[2]/div/div/div/div/div[2]/div/div/table/tbody/tr[2]/td/span[1]').click()  # 下载2
    sleep(200)
    # browser.refresh()  # 刷新
    sleep(5)
    browser.find_element(By.XPATH,
                         '//*[@id="febs"]/section/section/main/div/div/div/div[2]/div/div/div[2]/div[2]/div/div/div/div/div[2]/div/div/table/tbody/tr[3]/td/span[1]').click()  # 下载3
    sleep(200)
    print('\nok')


target = input('查询学校：')

options = webdriver.ChromeOptions()
options.binary_location = r"chrome-win64/chrome.exe"
# options.binary_location = r"/root/chrome-linux64/chrome"
# options.add_argument('--headless')  # 无界面
options.add_argument('--no-sandbox')
options.add_argument('--disable-gpu')
options.add_argument('--disable-dev-shm-usage')
options.add_argument('--ignore-certificate-errors')
options.add_argument("--incognito")  # 配置隐私模式

# prefs = {'profile.default_content_settings.popups': 1, 'download.default_directory': '../data/csv/'}  # 不弹窗直接下载;下载路径
# prefs = {'profile.default_content_setting_values.automatic_downloads': 1}
prefs = {'download.prompt_for_download': False, 'download.default_directory': '../data/csv/'}
options.add_experimental_option("prefs", prefs)
driver = webdriver.Chrome(options=options)

driver.implicitly_wait(5)
login(driver)
print(driver.page_source)
sleep(3)
# getdump(driver, target)
getdump(driver)
sleep(30)

sleep(5)
driver.quit()
