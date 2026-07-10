import pymysql
import datetime
from conf import *


# 攻击类型对应编号
def typenum(type):
    mapp = {
        '僵尸网络': 1,
        '代理IP': 11,
        'Tor节点': 12,
        '恶意IP': 14,
        '木马蠕虫攻击': 16,
        '扫描探测': 18,
        'webshell攻击': 20,
        '漏洞利用': 30,
        '暴力破解': 40,
        '拒绝服务攻击': 50,
        '恶意代码攻击': 60,
        '黑客工具': 70
    }
    return mapp[type]


# 将情报转换为K01私有情报的格式
def k01_intelligence():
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

    # TODO 限制时间，以后每天取更新的情报
    offset = 0
    sql = "select address,firstAttackTime,recentAttackTime,total,threatType,riskLevel from " + table_threat + " where atkflag = 0 limit 2000 OFFSET " + offset

    # +,[IP，0],[入库，7],[最近，8],[攻击次数，10],[类型，15],-,[等级，3],[归属地，感觉写-吧],[行业ALL],-,-,-

    cursor.execute(sql)
    days = datetime.datetime.now().strftime('%Y%m%d')
    res_file = days + '00001.dat'  # 输出文件

    # TODO 非空判断，如果是空就写-
    # TODO 时间戳不规则、为空判断

    res = cursor.fetchall()
    msg = ''
    for i in res:
        if i[4]:
            op = '+,' + str(i[0]) + ',' + i[1].strftime("%Y-%m-%d-%H:%M:%S") + ',' + i[2].strftime("%Y-%m-%d-%H:%M:%S") + ',' + str(i[3]) + ',' + str(typenum(i[4].split(',')[0])) + ',-,' + str(i[5]) + ',ALL,-,-,-\n'
            msg = msg + op

    print(msg)

    #
    with open(res_file, mode='w', encoding='utf-8') as f:
        f.write(msg)


k01_intelligence()

