# 从数据库取出每周活跃情报
import csv
import pymysql
from conf import *


def get_week_top(mo):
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

    # 攻击的情况
    if mo == 0:
        mode = '攻击'
        sql = "select address,threatType,location,total from " + table_threat + " where recentAttackTime between '" + weekbegintime + "' and '" + endtime + "' and atkflag = 0 order by total desc limit 100"
    # 外联的情况
    else:
        mode = '外联'
        sql = "select address,threatType,total from " + table_threat + " where recentAttackTime between '" + weekbegintime + "' and '" + endtime + "' and atkflag = 1 order by total desc limit 100"

    r = cursor.execute(sql)

    if r > 0:
        print('本周新增' + mode + '活跃情报：')
        recent = cursor.fetchall()
        for i in recent:
            k = ''
            for j in i:
                k = k + str(j) + '\t'
            print(k)
    else:
        print('本周无新增活跃情报')

    filename = week_top_file + day + mode + '-本周活跃情报TOP.json'
    with open(filename, mode='w', encoding='utf-8') as f:
        write = csv.writer(f, dialect='excel')
        for item in recent:
            write.writerow(item)


# x = input('0攻击 1外联：')
# get_week_top(int(x))

get_week_top(0)
get_week_top(1)

# select address from threat_attack where recentAttackTime between '2024-05-23 00:00:00' and '2024-05-23 12:00:00' limit 10;
