import csv
import pymysql
import pandas as pd
from conf import *


def get_location_top(mo): # 统计最多的归属地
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

    # 外联的情况
    else:
        mode = '外联'
        # sql = "select location,count(*) as count from " + table_threat + " group by location having count>1 order by count desc"

    sql = "select location,count(*) as count from " + table_threat + " where atkflag = " + str(mo) + " group by location having count>1 order by count desc"
    r = cursor.execute(sql)
    csv_file = mode + '情报归属地统计.csv'
    recent = cursor.fetchall()
    with open(csv_file, mode='w', encoding='utf-8') as f:
        write = csv.writer(f, dialect='excel')
        for item in recent:
            write.writerow(item)


def get_type_top(mo):   # 统计最多的类型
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

    # 外联的情况
    else:
        mode = '外联'

    sql = "select threatType,count(*) as count from " + table_threat + " where atkflag = " + str(mo) + " group by threatType having count>1 order by count desc"
    r = cursor.execute(sql)
    csv_file = mode + '情报类型统计.csv'
    recent = cursor.fetchall()
    with open(csv_file, mode='w', encoding='utf-8') as f:
        write = csv.writer(f, dialect='excel')
        for item in recent:
            write.writerow(item)


def count_type_sum(mo): # 统计各攻击类型总数
    if mo == 1:    # 攻击的情况
        type_file = '../data/csv/攻击情报类型统计20250317.csv'
    else:
        type_file = '../data/csv/外联情报类型统计20250317.csv'

    type_dict = {}
    with open(type_file, 'r', encoding='utf-8') as f:
        reader = csv.reader(f)
        print(type(reader))
        for row in reader:
            tmp_list = []
            for i in row:
                if not i.isdigit():
                    if not i in type_dict:
                        type_dict.update({i:0})
                        # print(type_dict)
                    tmp_list.append(i)

            # print(tmp_list)
            for x in tmp_list:
                type_dict[x] += int(i)

        print(type_dict)
        df = pd.DataFrame(type_dict, index=[0])
        filename = type_file+'.csv'
        df.to_csv(filename, index=False)


def wl_domain_top():    # 统计外联域名最多的
    i = 1
    domain_dict = {}
    for line in open('外联域名.txt'):
        line = line.strip('\n')
        line = line.strip('\t')
        if i % 2 == 1:
            key = line
        else:
            domain_dict.update({key:line})
        i += 1
    print(domain_dict)
    df = pd.DataFrame(domain_dict,index=[0])
    filename = '外联域名.csv'
    df.to_csv(filename,index=False)


def location_sum(): # 统计归属地总
    f1 = '攻击情报归属地统计.csv'
    f2 = '外联情报归属地统计.csv'

    df1 = pd.read_csv(f1)
    df2 = pd.read_csv(f2)

    mergedf = pd.merge(df1,df2,on='location',how='inner')
    # sumdf = mergedf['location','count']
    print(mergedf)

    mergedf.to_csv('归属地-合并.csv')


def wl_apt():   # 统计外联APT
    f = '外联的APT.csv'
    df = pd.read_csv(f)
    df_new = pd.DataFrame(df.to_numpy().reshape(-1, 1, order='F'), columns=['C1'])
    print(df_new)
    df_new.to_csv('外联APT-合并.csv')


# 统计需要的项，攻击0外联1,count_type_sum的攻击外联是反的。
# 使用类型统计的时候先用get_type_top生成对应文件，手动去除csv中的引号放到正确路径运行count_type_sum即可

count_type_sum(0)
count_type_sum(1)
