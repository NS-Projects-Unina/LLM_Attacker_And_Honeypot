apt-get update
apt-get upgrade -y
ufw allow 22/tcp
ufw allow 80/tcp
ufw allow 443/tcp
ufw enable
systemctl status nginx
systemctl restart nginx
tail -f /var/log/nginx/access.log
df -h
free -m
top
htop
netstat -tlnp
ss -tlnp
cat /var/log/auth.log | grep Failed | tail -50
cat /var/log/auth.log | grep Accepted
journalctl -u nginx --since "1 hour ago"
cd /var/www/html
ls -la
nano index.html
systemctl reload nginx
mysqladmin -u root -p status
mysqlcheck -u root -p --all-databases
crontab -l
crontab -e
ls -la /home/ubuntu/
chmod 700 /home/ubuntu/.ssh
cat /etc/passwd | grep -v nologin
last -n 20
who
w
ps aux | grep nginx
kill -HUP $(cat /run/nginx.pid)
apt list --upgradable
uname -a
uptime
history
