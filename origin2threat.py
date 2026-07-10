# origin2（来源为2，即单独遍历B段的IP列表）的情报查询入库，部分代码origin2可使用
import csv
from itertools import islice
import pymysql
import urllib3
from threat import threatsearch, checkdb
from login import *
from conf import *
from origin3threat import *


def getnum():  # 获取遍历位置
    with open(count_file, 'r', encoding='utf8') as fc:
        num = fc.read()
        fc.close()
        return num


def writenum(num):  # 重写遍历位置
    with open(count_file, 'w', encoding='utf8') as fcr:
        fcr.seek(0)
        fcr.truncate()
        fcr.write(str(int(num) + 500))
        fcr.close()


def csv_write():
    connection = pymysql.connect(
        host=db_host,  # 数据库主机名
        port=db_port,  # 数据库端口号，默认为3306
        user=db_user,  # 数据库用户名
        passwd=db_password,  # 数据库密码
        db=db,  # 数据库名称
        # charset=charset  # 字符编码
    )

    # 创建游标对象
    cursor = connection.cursor()
    datapath = threatpath_csv_o3
    with open(datapath, 'r', encoding='utf-8') as f:
        reader = csv.reader(f)
        # 获取表头和数据
        header = next(reader)

        data = [row for row in reader]

        # 构造表结构
        fields = ','.join(['`' + field + '`' for field in header])
        value_marks = ','.join(['%s'] * len(header))

        # 构造插入语句
        insert_query = f"REPLACE INTO {table_threat} ({fields}) VALUES ({value_marks})"
        # 将数据插入到数据库中
        print(insert_query)
        cursor.executemany(insert_query, data)

        # 提交更改并关闭连接
        connection.commit()
        print('入库完成\n')


def origin2_getthreat(num):
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    cookie, act, rft = login(url_login_api, username, passwd)  # 登录

    connection = pymysql.connect(
        host=db_host,  # 数据库主机名
        port=db_port,  # 数据库端口号，默认为3306
        user=db_user,  # 数据库用户名
        passwd=db_password,  # 数据库密码
        db=db,  # 数据库名称
        # charset=charset  # 字符编码
    )

    # 创建游标对象
    cursor = connection.cursor()

    with open(filename_o3, 'r', encoding='utf-8') as f:
        reader = csv.reader(f)
        for row in islice(reader, num, num + 500):  # 读取行，索引从0开始，左闭右开
            ip = row[0]
            if checkdb(cursor, ip, 1) * checkdb(cursor, ip, 0):  # 在攻击和外联数据库同时去重
                # if 1 * 1:
                error = 999
                threat_j = ''
                msg = '查询失败，原因：网络错误'
                while msg == '查询失败，原因：读取超时' or msg == '查询失败，原因：网络错误':
                    error, threat_j, msg = threatsearch(url_search, ip, 1, cookie, act, rft)  # 按外联查一次
                    print(threat_j)
                    print(datetime.datetime.now())  # 打印时间
                    if error == 0:
                        with open(threatpath_json_o3, "a", encoding='utf-8') as f2:
                            f2.write(str(threat_j) + "\n")
                if check_doubletype(threat_j):  # 如果属于攻击再查一次
                    error = 999
                    threat_j = ''
                    msg = '查询失败，原因：网络错误'
                    while msg == '查询失败，原因：读取超时' or msg == '查询失败，原因：网络错误':
                        error, threat_j, msg = threatsearch(url_search, ip, 0, cookie, act, rft)  # 按攻击查一次
                        if error == 0:
                            f2.write(str(threat_j) + "\n")



num_atk, num_out = newthreat_o23(2)
# num = getnum()
origin3_getthreat(int(num))
j2c_o23(2)
csv_write()
# writenum(num)
num_atk_new, num_out_new = newthreat_o23(2)
with open(increase_file, 'a', encoding='utf8') as fin:
    fin.write(
        day + '  新增攻击情报' + str(num_atk_new - num_atk) + '条  新增外联情报' + str(num_out_new - num_out) + '条\n')
    fin.close()
print('finish!')
