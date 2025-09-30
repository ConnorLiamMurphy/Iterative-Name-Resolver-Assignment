from os.path import split

from dnslib import DNSRecord, DNSHeader, DNSBuffer, DNSQuestion, RR, QTYPE, RCODE
from socket import socket, SOCK_DGRAM, AF_INET

"""
There are 13 root servers defined at https://www.iana.org/domains/root/servers
"""

ROOT_SERVER = "199.7.83.42"    # ICANN Root Server
DNS_PORT = 53
cache = {}
def get_dns_record(udp_socket, domain: str, parent_server: str, record_type):
  q = DNSRecord.question(domain, qtype=record_type)
  q.header.rd = 0  # Recursion Desired?  NO
  #print("DNS query", repr(q))
  try:
    udp_socket.sendto(q.pack(), (parent_server, DNS_PORT))
    pkt, _ = udp_socket.recvfrom(8192)
  except TimeoutError:
    print("timed out trying next server")
    return ["Timeout"]
  buff = DNSBuffer(pkt)
  name_servers = []
  answers = []
  """
  RFC1035 Section 4.1 Format

  The top level format of DNS message is divided into five sections:
  1. Header
  2. Question
  3. Answer
  4. Authority
  5. Additional
  """

  header = DNSHeader.parse(buff)
  #print("DNS header", repr(header))
  if q.header.id != header.id:
    print("Unmatched transaction")
    return ["unmatched transaction"]
  if header.rcode != RCODE.NOERROR:
    print("unknown or non existent domain")
    return ["unknown or non existent domain"]

  # Parse the question section #2
  for k in range(header.q):
    q = DNSQuestion.parse(buff)
    #print(f"Question-{k} {repr(q)}")

  # Parse the answer section #3
  for k in range(header.a):
    a = RR.parse(buff)
    #print(f"Answer-{k} {repr(a)}")
    if a.rtype == QTYPE.A or a.rtype == QTYPE.AAAA:
      if record_type == "A" or record_type == "AAAA":
        answers.append(a.rdata)
    if a.rtype == QTYPE.CNAME:
      answers.append("alias")
      answers.append(f"{a.rdata}")

  if record_type == "A" or record_type == "AAAA":
    if not answers:
      name_servers.append("NS")



  # Parse the authority section #4
  for k in range(header.auth):
    auth = RR.parse(buff)
    #print(f"Authoritative-{k} {repr(auth)} Name: {auth.rname}")
    name_servers.append(f"{auth.rdata}")
    #{auth.rname}*



  # Parse the additional section #5
  for k in range(header.ar):
    adr = RR.parse(buff)
    #print(f"Additional-{k} {repr(adr)} Name: {adr.rname}")
    #name_servers.append(f"{adr.rdata}")

  if answers:
    return answers
  else:
    return name_servers

def error_handling(message):
  if message == "unknown or non existent domain" or message == "unmatched transaction":
    return True
  else:
    return False

def timeout_handling(message):
  if message == "Timeout":
    return True
  else:
    return False

def check_parent(dn):
  dn = dn.split(".")
  for i in range(1, len(dn)):
    parent = ".".join(dn[i:])
    if parent in cache.keys():
      return cache[parent][2], len(parent.split('.')) - 1
  return '', 0


if __name__ == '__main__':
  sock = socket(AF_INET, SOCK_DGRAM)
  sock.settimeout(2)
  domain_name = ''
  cache_alias = []
  while True:
      if not domain_name:
        domain_name = input("Enter a domain name or .exit (.info for more commands)> ")

      if domain_name == '.exit':
        break

      if domain_name == '.info':
        print("'.clear' to clear cache")
        print("'.list' to see the domains saved in your cache")
        print("'.remove n' to choose a specific domain to remove by number (n)")
        domain_name = ''
        continue

      if domain_name.startswith('.remove'):
        temp = domain_name.split(' ')
        num = int(temp[1])
        if (num < 1) or (num>len(cache.keys())):
          print("you must remove an item on the list")
        for i, key in enumerate(cache.keys(), start=1):
          if i == num:
            cache.pop(key)
            break
        domain_name = ''
        continue

      if domain_name == '.clear':
        cache.clear()
        domain_name = ''
        continue

      if domain_name == '.list':
        for i, key in enumerate(cache.keys(), start=1):
          print(f"{i} - {key}")
          #for j in cache[key]:
            #print(j)
        domain_name = ''
        continue

      if domain_name.split('.').pop() != '':
        domain_name = domain_name + '.'

      val = [ROOT_SERVER]
      if domain_name in cache.keys():
        if cache[domain_name][0]:
          print("domain is in cache")
          print("IP4 addresses:")
          for i in cache[domain_name][0]:
            print(i)
          print("IP6 addresses:")
          for i in cache[domain_name][1]:
            print(i)
          cache_alias = []
          domain_name = ''
          continue

      verify, cache_num = check_parent(domain_name)
      if verify:
        val = verify


      while True:
        split_domain = domain_name.split('.')
        for i in range(0,len(split_domain)):
          if not split_domain[i]:
            split_domain.pop(i)

        if len(split_domain) <= 1:
          print("unknown or non existent domain")
          domain_name = ''
          break


        query_domain = split_domain.pop()
        if query_domain.split('.').pop() != '':
          query_domain = query_domain + '.'
        if cache_num == 0:
          print("querying: " + val[0] +" with " + query_domain)
          val = get_dns_record(sock, query_domain, val[0], "NS")

          if error_handling(val[0]):
            cache_alias = []
            domain_name = ''
            break



          if query_domain not in cache.keys():
            cache[query_domain] = [[], [], val]
          else:
            if not cache[query_domain][2]:
              cache[query_domain][2] = val

        query_domain = split_domain.pop() + '.' + query_domain
        if not cache_num > 1:
          if cache_num == 1:
            print('retrieved parent data from cache')


          pre_val = val
          for i in pre_val:
            print("querying: " + i + " with " + query_domain)
            val = get_dns_record(sock, query_domain, i, "NS")
            if not timeout_handling(val[0]):
              break

          if error_handling(val[0]):
            cache_alias = []
            domain_name = ''
            break

          if query_domain not in cache.keys():
            cache[query_domain] = [[], [], val]
          else:
            if not cache[query_domain][2]:
              cache[query_domain][2] = val


        if split_domain:
          while split_domain:
            query_domain = split_domain.pop() + '.' + query_domain

        if cache_num >= 2:
          print('retrieved parent data from cache')
        while True:
          pre_val = [val[0]]
          print("querying: " + val[0] + " with " + query_domain)
          val = get_dns_record(sock, query_domain, val[0], "A")
          if val[0] == "NS":
            val.pop(0)
          else:
            break
        if error_handling(val[0]):
          cache_alias = []
          domain_name = ''
          break
        if val[0] == "alias":
          cache_alias.append(domain_name)
          print("Address is aliased, querying again using " + val[1])
          domain_name = val[1]
          break
        cache_alias.append(domain_name)
        for i in cache_alias:
          if i not in cache.keys():
            cache[i] = [[], [], []]
        print("IP4 addresses:")
        for i in val:
          for j in cache_alias:
            cache[j][0].append(i)
          print(i)
        print("IP6 addresses:")
        pre_val = get_dns_record(sock, query_domain, pre_val[0], "AAAA")
        if pre_val[0] == "NS":
          for j in cache_alias:
            cache[j][1] = ["unresolvable"]
          print("unresolvable")
        else:
          for i in pre_val:
            for j in cache_alias:
              cache[j][1].append(i)
            print(i)
        cache_alias = []
        domain_name = ''
        break

        # Use the function get_dns_record(____) (from the starter code
        # below) to resolve the IP address of the domain name in question
  sock.close()