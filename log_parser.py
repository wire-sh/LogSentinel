import re
import json
# SYSTEMD journal
'''

pattern_time = r"((Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Sept|Oct|Nov|Dec) [0-9]{1,2} [0-9]{2}:[0-9]{2}:[0-9]{2})" # Ay arasına boşluk koyma ondan olmuyormuş

with open("log") as file:
    name = file.read()
    result_time = re.findall(pattern_time,name)
    name = name.replace(str(result_time[0][0]),"")
liste = ()
liste = name.split(" ")
result_process = liste[2].split("[") # 0
result_pid = result_process[-1].split("]")
metin = ""
for text in liste[3:]:
    metin = metin + str(text) + " "

output = {
    "timestamp":(result_time[0][0]),
    "hostname":liste[1],
    "process":result_process[0],
    "pid":result_pid[0],
    "message":metin
}

with open("log.json","w+") as f:
    json.dump(output, f, indent=4)
'''

#------------------------
#
#

facility_codes = {
    0:"kernel messages",
    1:"user-level messages",
    2:"mail system",
    3:"system daemons",
    4:"security/authorization messages",
    5:"syslogd",
    6:"line printer",
    7:"network news",
    8:"UUCP",
    9:"clock daemon",
    10:"security/authorization messages (private)",
    11:"FTP daemon",
    12:"NTP subsystem",
    13:"log audit",
    14:"log alert",
    15:"clock daemon (note 2)",
    16:"local0",
    17:"local1",
    18:"local2",
    19:"local3",
    20:"local4",
    21:"local5",
    22:"local6",
    23:"local7"
}
severity_codes = {
    0:"Emergency",
    1:"Alert",
    2:"Critical",
    3:"Error",
    4:"Warning",
    5:"Notice",
    6:"Informational",
    7:"Debug"
}
'''
with open("log") as f:
    file = f.read()

for iter in file:
    if iter == "[":
        index1=file.index(iter)
    if iter == "]":
        new_file = file[index1+1:file.index(iter)] # Structed data
        other = file[file.index(iter)+1:] # message
        that = file[:index1]

pri_code = re.findall("<([0-9]{2})>",that) # (..) bu şekilde sadece bunun içinde ki ni alır
protocol_vers = int(re.findall(">([0-9]{1})",that)[0])
timestamp=that.split(" ")[1]
hostname=that.split(" ")[2]
appName=that.split(" ")[3]
pid=that.split(" ")[4]
msgID=that.split(" ")[5]
facility_messages = facility_codes[int(int(pri_code[0]) /  8)]
severity = severity_codes[int(int(pri_code[0]) %  8)]

output1 = {
    "PRI":f"{facility_messages} || {severity}",
    "ProtocolVers":protocol_vers,
    "timestamp":timestamp,
    "Hostname":hostname,
    "AppName":appName,
    "ProccID":pid,
    "msgID":msgID,
    "StructedData":new_file,
    "Messages":other
}
with open("log1.json","w+") as f:
    json.dump(output1, f, indent=4)
'''

# Klasik BSD Formatı
with open("log") as f:
    file = f.read()

pri_str = re.findall(r'<([0-9]{2})>', file)
every = file.split(" ")

if pri_str != []:
    pri_str = pri_str[0]
    pri = int(pri_str)
    facility_index = pri // 8
    severity_index = pri % 8
    fc = facility_codes[facility_index]
    sc = severity_codes[severity_index]
else:
    fc = "xx"
    sc = "xx"

for i in every[4]:
    if i == "[":
        index1=every[4].index(i)
    if i == "]":
        pid = every[4][index1+1:every[4].index(i)]
        tag = every[4][:index1]
msg = ""
for i in every[5:]:
    msg = msg + str(i) + " "
output2 = {
    "PRI": f"{fc} || {sc}",
    "timestamp":f"{every[0]} {every[1]} {every[2]}",
    "hostname":every[3],
    "tag":tag,
    "pid":pid,
    "messages":msg
}
with open("log2.json","w+") as f:
    json.dump(output2, f, indent=4)
'''
    Hatalı noktalar:
    Regex deseni çift tırnak içinde, ama dışarıdaki f-string de çift tırnak kullanıyor → bu tırnaklar karışıyor.
    F-string içinde parantezlerin açılıp kapanması karmaşık ve kaçırılmış.
'''
