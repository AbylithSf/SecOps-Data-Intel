import dns.resolver
import time
import smtplib
from email.mime.text import MIMEText
import ping3
from conf import *


def erroralert(msg):
    # 邮件内容设置
    message = MIMEText(msg, 'plain', 'utf-8')
    # 邮件主题
    message['Subject'] = 'DNS状态监测异常提醒'
    # 发送方信息
    message['From'] = sender
    # 接受方信息
    message['To'] = receivers2[0]

    # 登录并发送邮件
    try:
        # 连接到服务器
        smtpObj = smtplib.SMTP_SSL(mail_host, 465)
        # 登录到服务器
        smtpObj.login(mail_user, mail_pass)
        # 发送
        smtpObj.sendmail(
            sender, receivers, message.as_string())
        # 退出
        smtpObj.quit()
        print('success')
    except smtplib.SMTPException as e:
        print('error', e)  # 打印错误


def ping_dns(host, time_out=1):  # 超时默认1秒
    print(f'host = {host}, time_out = {time_out}')
    try:
        response_time = ping3.ping(host, timeout=time_out)
        print(f'response_time: [{response_time}]')
        #  如果能ping通（测试发现ping不通时函数有一定几率不到超时时间就提前返回）
        if response_time is not False and response_time is not None:
            print(
                f'ping3.ping({host}, timeout={time_out}) response_time: [{response_time}]')
            return True

    except Exception as e:
        print(f"检测Ping发生错误：{e}")
        # raise Exception(f"Error，检测 IP[{ip}] 检测Ping发生错误：{e}")
        pass

    # 不能ping通（超时或异常）
    return False


def resolve_domain(domain):
    resolver = dns.resolver.Resolver()
    start = time.perf_counter()
    try:
        response = resolver.resolve(domain, 'A')
        for rdata in response:
            print(rdata)
        end = time.perf_counter()
        return 0, end - start
    except dns.resolver.NoAnswer:
        print(f'无法解析域名: {domain}')
        end = time.perf_counter()
        return 1, end - start
    except dns.resolver.NXDOMAIN:
        print(f'域名不存在: {domain}')
        end = time.perf_counter()
        return 2, end - start
    except dns.exception.Timeout:
        print('DNS 服务器超时')
        end = time.perf_counter()
        return 3, end - start


def dnscheck():
    domain = '#'
    a, t = resolve_domain(domain)
    print(a, t)
    if not a == 0:
        if a == 3:
            msg = 'DNS响应超时'
        elif a == 2:
            msg = 'DNS回复域名不存在'
            erroralert(msg)
        elif a == 1:
            msg = 'DNS无法解析域名'
            erroralert(msg)
    else:
        if t > 4:
            msg = 'DNS响应超过4秒'
            erroralert(msg)


def dnsping():
    host = '#'
    for i in range(10):
        r = ping_dns(host)
        time.sleep(1)
    if not r:
        msg = 'DNSping不通'
        erroralert(msg)

dnsping()
# dnscheck()