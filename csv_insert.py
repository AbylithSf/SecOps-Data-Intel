import csv
import pymysql
from conf import *


def csv_write(mo):
    connection = pymysql.connect(
        host=db_host,  # 数据库主机名
        port=db_port,  # 数据库端口号，默认为3306
        user=db_user,  # 数据库用户名
        passwd=db_password,  # 数据库密码
        db=db,  # 数据库名称
        #charset=charset  # 字符编码
    )

    # 创建游标对象
    cursor = connection.cursor()

    # 攻击的情况
    if mo == 0:
        datapath = threat_attack_path
        # table_threat = table_threat_attack
    # 外联的情况
    else:
        datapath = threat_outgoing_path
        # table_threat = table_threat_outgoing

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


def csv_dump_write():
    connection = pymysql.connect(
        host=db_host,  # 数据库主机名
        port=db_port,  # 数据库端口号，默认为3306
        user=db_user,  # 数据库用户名
        passwd=db_password,  # 数据库密码
        db=db,  # 数据库名称
        #charset=charset  # 字符编码
    )

    # 创建游标对象
    cursor = connection.cursor()


    path_a = csv_dump_path + 'Attack_IP_log_' + day + '.csv'
    path_b = csv_dump_path + 'outgoing_domain_' + day + '.csv'

    with open(path_a, 'r', encoding='utf-8') as f:
        reader = csv.reader(f)
        # 获取表头和数据
        header = ['sip', 'last_atk_time', 'sga', 'device', 'cet_atksvr_num', 'cet_atk_num', 'type']
        next(reader)
        data = [row for row in reader]

        # 构造表结构
        fields = ','.join(['`' + field + '`' for field in header])
        value_marks = ','.join(['%s'] * len(header))
        # 构造插入语句
        insert_query = f"INSERT INTO {table_attack_dump} ({fields}) VALUES ({value_marks})"
        # 将数据插入到数据库中
        print(insert_query)

        cursor.executemany(insert_query, data)
        # 提交更改并关闭连接
        connection.commit()

        print(data)

    with open(path_b, 'r', encoding='utf-8') as f:
        reader = csv.reader(f)
        # 获取表头和数据
        header = ['url_key', 'next_dns', 'dip', 'time', 'category', 'request_host_count', 'device', 'request_count']
        next(reader)
        data = [row for row in reader]
        # data = ['%%' if i == '%' else i for i in data]# 还有问题，因为它是嵌套的list

        # 构造表结构
        fields = ','.join(['`' + field + '`' for field in header])
        value_marks = ','.join(['%s'] * len(header))
        # 构造插入语句
        # insert_query = f"INSERT INTO {table_outgoing_dump} ({fields}) VALUES ({value_marks})"
        insert_query = f'INSERT INTO %s (%s) VALUES (%s)'.format(table_outgoing_dump,fields, value_marks)
        # insert_query.update(insert_query, (table_outgoing_dump,fields, value_marks))
        # 将数据插入到数据库中
        print(insert_query)

        cursor.executemany(insert_query, data)
        # 提交更改并关闭连接
        connection.commit()

# csv_write(0)
# csv_write(1)
# csv_dump_write()