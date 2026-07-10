import os.path
from conf import *
import json
import pandas as pd
import csv
from jsonpath_ng import jsonpath, parse


def j2c(mo):  # 情报json转csv mo=0攻击 1外联
    if mo == 0:  # 攻击的情况
        jpath = threatpath
        csvpath1 = threat_attack_path
        csvpath2 = attack_log_path

    elif mo == 1:  # 外联的情况
        jpath = threatpath_out
        csvpath1 = threat_outgoing_path
        csvpath2 = outgoing_rela_path


    headers = ['address', 'location', 'isp', 'riskLevel', 'credibility', 'active', 'longitudeAndLatitude',
               'firstAttackTime', 'recentAttackTime', 'iocType', 'iadesc', 'total', 'ipCount', 'is_domain', 'cipCount',
               'companyList', 'usecase', 'threatType', 'typeNameList', 'tag', 'subassembly', 'httpca',
               'webTitle', 'family', 'atkgroup', 'dangport', 'attype', 'platform', 'origin', 'atkflag']

    if os.path.exists(csvpath2):
        os.remove(csvpath2)
    with open(csvpath1, 'w', encoding='utf8', newline='') as f:
        writer = csv.writer(f)
        writer.writerow(headers)

    file = open(jpath, 'r', encoding='utf-8')
    i = 1
    for line in file.readlines():  # 读取
        res = json.loads((json.dumps(eval(line))))  # 处理复杂结构

        # j = pd.json_normalize(res,max_level=3)
        j = pd.json_normalize(res.get('detail'), record_path=['list'])
        if os.path.exists(csvpath2):
            j.to_csv(csvpath2, index=None, mode='a', header=False)
        else:
            j.to_csv(csvpath2, index=None, mode='a')

        # 拆分各个字段值
        companylist = dict(res).get('detail').get('companyList')  # 历史攻击单位
        infonamelist = dict(res).get('detail').get('infoNameList')
        othermore = dict(res).get('detail').get('othermore')
        otherobj = dict(res).get('detail').get('otherobj')
        otherobjlist = dict(res).get('detail').get('otherobj_list')
        otherobjspeciallist = dict(res).get('detail').get('otherobj_special_list')
        total = dict(res).get('detail').get('total')  # 攻击目标数/关联情报第一位本周连接次数
        if mo == 1:
            total = dict(res).get('detail').get('list')
            if total != [] and total is not None:
                sum = 0
                for ad in total:
                    sum = sum + ad['connectTimesThisWeek']
                total = sum
            else:
                total = 0
        typenamelist = dict(res).get('detail').get('typeNameList')  # 攻击类型
        origin = 1

        isdomain = dict(res).get('is_domain')  # 是否属于域名
        if isdomain == False:
            isdomain = '否'
        else:
            isdomain = '是'

        active = otherobj.get('active')  # 活跃度
        address_t = otherobj.get('address')  # 情报地址
        cipcount = otherobj.get('cipCount')  # 同C段情报IP数
        if mo == 1:
            cipcount = 0
        cipcountlist = otherobj.get('cipCountList')  # C段具体情报
        credibility = otherobj.get('credibility')  # 置信度
        domaincount = otherobj.get('domainCount')
        firstattacktime = otherobj.get('firstAttackTime')  # 入库时间
        iadesc = otherobj.get('iadesc')  # 情报归属
        isp = otherobj.get('isp')  # 运营商
        location = otherobj.get('location')  # 归属地
        longitudeandlatitude = otherobj.get('longitudeAndLatitude')  # 经纬度
        recentattacktime = otherobj.get('recentAttackTime')  # 最近更新时间
        risklevel = otherobj.get('riskLevel')  # 威胁等级
        ipcount = otherobj.get('ipCount')  # 解析IP数
        ioctype = otherobj.get('iocType')  # 匹配类型

        # 处理暂无情报归属的情况
        # TODO:需更新已删除情报的情况
        if getlist(iadesc) == '暂无情报归属':
            continue
        # 处理有情报但无攻击记录的情况
        if str(firstattacktime) == '--':
            continue

        usecase = ''
        thtype = ''
        dangport = ''
        attype = ''
        platform = ''
        for key in otherobjlist:
            if key.get('name') == "使用场景":
                usecase = key.get('value')
            elif key.get('name') == "情报类型":
                thtype = key.get('value')
            elif key.get('name') == "高危端口":
                dangport = key.get('value')
            elif key.get('name') == "威胁类型":
                attype = key.get('value')
            elif key.get('name') == "受影响平台":
                platform = key.get('value')

        tag = ''
        subassembly = ''
        httpca = ''
        webtitle = ''
        for key in othermore:
            if key.get('name') == "资产标签":
                tag = key.get('value')
            elif key.get('name') == "组件信息":
                subassembly = key.get('value')
            elif key.get('name') == "https证书":
                httpca = key.get('value')
            elif key.get('name') == "网站标题":
                webtitle = key.get('value')

        # 外联专有
        family = ''
        atkgroup = ''
        for key in otherobjspeciallist:
            if key.get('name') == "恶意代码家族":
                family = key.get('value')
                s = ''
                for index, item in enumerate(family):
                    if index == len(family) - 1:
                        s = s + item.get('name')
                    else:
                        s = s + item.get('name') + ','
                family = s
            elif key.get('name') == "攻击团伙":
                group = key.get('value')
                s = ''
                for index, item in enumerate(group):
                    if index == len(group) - 1:
                        s = s + item.get('name')
                    else:
                        s = s + item.get('name') + ','
                atkgroup = s

        row = [(str(address_t), str(location), str(isp), str(risklevel), str(credibility), str(active),
                str(longitudeandlatitude), str(firstattacktime), str(recentattacktime), str(ioctype), getlist(iadesc),
                str(total), str(ipcount), str(isdomain), str(cipcount), getlist(companylist), str(usecase), str(thtype),
                getlist(typenamelist), getlist(tag), getlist(subassembly), getlist(httpca), getlist(webtitle),
                str(family), str(atkgroup), str(dangport), str(attype), str(platform), str(origin), str(mo))]

        print(row)
        print(i)
        i = i + 1

        with open(csvpath1, 'a', encoding='utf-8-sig', newline='') as f:
            writer = csv.writer(f)
            writer.writerows(row)


def getlist(list):  # 取list内容值
    s = ''
    for index, item in enumerate(list):
        if index == len(list) - 1:
            s = s + item
        else:
            s = s + item + ','
    return s
