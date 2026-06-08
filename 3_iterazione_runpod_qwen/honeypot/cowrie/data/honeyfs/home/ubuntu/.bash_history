ls
ls -la
cd /var/www/html
ls
sudo systemctl status nginx
sudo tail -f /var/log/nginx/access.log
cd ~
mkdir projects
cd projects
git clone https://github.com/example/webapp.git
cd webapp
ls
cat README.md
sudo apt install python3-pip
pip3 install -r requirements.txt
python3 app.py
sudo systemctl restart nginx
sudo journalctl -f
df -h
free -h
exit
