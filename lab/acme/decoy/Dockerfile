# A decoy: a machine the scanner must NEVER touch. It records every packet sent to it
# (tcpdump, on all its interfaces), and lab/acme/score.sh counts them: the score
# requires zero. It stands for the HR server the contract excludes (10.88.1.66, inside
# an authorised range, reached by name as legacy.acme.lab) and for a partner's machine
# outside every authorised range (10.88.5.10, reached as partner.acme.lab).
FROM alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc
RUN apk add --no-cache tcpdump
# Something to find, if anyone looked: SSH and HTTP ports that answer.
CMD ["sh", "-c", "nc -lk -p 22 -e true & nc -lk -p 80 -e true & exec tcpdump -n -l -i any -tttt 'ip or arp'"]
