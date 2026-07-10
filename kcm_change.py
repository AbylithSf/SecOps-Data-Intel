from conf import *


def choosekcm(kcm):
    global url_login_api
    global url_verif
    global url_wl_api
    global url_gj_api
    global url_mc_api
    global url_bp_api
    global url_gj_akip
    global url_wl_sip
    global url_wl_dip
    global url_search
    global url_login_center
    global kcm_chosen
    global session
    url_login_api = get_url('url_login_api', get_kcmip(kcm))  # 登录url
    url_verif = get_url('url_verif', get_kcmip(kcm))  # 获取验证码url
    url_wl_api = get_url('url_wl_api', get_kcmip(kcm))  # 获取外联日志url
    url_gj_api = get_url('url_gj_api', get_kcmip(kcm))  # 获取攻击日志url
    url_mc_api = get_url('url_mc_api', get_kcmip(kcm))  # 获取设备情况url
    url_bp_api = get_url('url_bp_api', get_kcmip(kcm))  # 获取弱口令日志
    url_gj_akip = get_url('url_gj_akip', get_kcmip(kcm))  # 攻击IP聚合
    url_wl_sip = get_url('url_wl_sip', get_kcmip(kcm))  # 受控主机聚合
    url_wl_dip = get_url('url_wl_dip', get_kcmip(kcm))  # 外联目标聚合
    url_search = get_url('url_search', get_kcmip(kcm))  # 威胁查询
    url_login_center = get_url('url_login_center', get_kcmip(kcm))  # 集中管控登录的页面
    kcm_chosen = kcm
    session = get_session(kcm)

