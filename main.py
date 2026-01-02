from datetime import datetime
import socket
import ssl
from PyQt5 import QtWidgets
import sqlite3
import requests
import pandas as pd
from PyQt5.QtCore import QFile, QTextStream




# Function to initialize the database
def init_db():
    conn = sqlite3.connect('vulnerabilities.db')
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS vulnerabilities 
                (id INTEGER PRIMARY KEY, 
                 url TEXT, 
                 vulnerability_type TEXT, 
                 description TEXT)''')
    conn.commit()
    conn.close()


# Function to store vulnerabilities in the database
def store_vulnerability(url, vuln_type, description):
    conn = sqlite3.connect('vulnerabilities.db')
    c = conn.cursor()
    c.execute("INSERT INTO vulnerabilities (url, vulnerability_type, description) VALUES (?, ?, ?)",
              (url, vuln_type, description))
    conn.commit()
    conn.close()


# Example of a simple vulnerability scan for SQL injection
def test_sql_injection(url):
    payload = "' OR 1=1 --"
    test_url = f"{url}?id={payload}"
    try:
        response = requests.get(test_url)
        if "error" in response.text or "SQL" in response.text:
            store_vulnerability(url, "SQL Injection", "SQL Injection vulnerability detected.")
            return True
    except Exception as e:
        return False
    return False

def check_server_version_disclosure(url):
    try:
        response = requests.get(url)
        headers = response.headers

        # Check if the 'Server' or 'X-Powered-By' headers exist
        if 'Server' in headers or 'X-Powered-By' in headers:
            server_info = headers.get('Server', '') or headers.get('X-Powered-By', '')
            description = f"Server Version Disclosure: {server_info}"
            store_vulnerability(url, "Server Version Disclosure", description)
            return server_info
        else:
            return None
    except Exception as e:
        return None
def test_method(url, method):
    try:
        if method == 'PUT':
            # Send a dummy file to test if PUT is allowed
            response = requests.put(url, data="test file content")
        elif method == 'DELETE':
            # Attempt to delete the resource
            response = requests.delete(url)
        elif method == 'TRACE':
            # TRACE method
            response = requests.request('TRACE', url)
        elif method == 'CONNECT':
            # CONNECT is more complex, but we can still try to initiate the connection
            response = requests.request('CONNECT', url)
        else:
            return None

        # If the method is allowed (indicated by status 200, 201, or 204)
        if response.status_code in [200, 201, 204]:
            return True
    except Exception as e:
        pass
    return False
def banner_grabbing(host, port):
    try:
        # Open a socket connection to the server
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(5)  # Timeout of 5 seconds
        sock.connect((host, port))

        # Receive the banner
        banner = sock.recv(1024).decode().strip()
        sock.close()

        # If we receive a banner, store it in the database
        if banner:
            description = f"Banner Grabbing on Port {port}: {banner}"
            store_vulnerability(host, "Banner Grabbing", description)
            return banner
        else:
            return None
    except Exception as e:
        return None
# Function to check for vulnerable HTTP methods
def check_vulnerable_methods(url):
    try:
        response = requests.options(url)
        allowed_methods = response.headers.get('Allow', '')

        vulnerable_methods = ['PUT', 'DELETE', 'TRACE', 'CONNECT']
        found_methods = []

        # If 'Allow' header is available, check for vulnerable methods in it
        if allowed_methods:
            found_methods = [method for method in vulnerable_methods if method in allowed_methods]
        else:
            # If 'Allow' is not available, manually test each method
            for method in vulnerable_methods:
                if test_method(url, method):
                    found_methods.append(method)

        if found_methods:
            description = f"Vulnerable HTTP Methods enabled: {', '.join(found_methods)}"
            store_vulnerability(url, "Vulnerable HTTP Methods", description)
            return found_methods
        else:
            return None
    except Exception as e:
        return None


# Function to check for X-Frame-Options vulnerability
def check_x_frame_options(url):
    try:
        response = requests.get(url)

        # Check if X-Frame-Options header is present
        x_frame_options = response.headers.get('X-Frame-Options', '')

        if not x_frame_options:
            description = "X-Frame-Options header is missing."
            store_vulnerability(url, "X-Frame-Options Missing", description)
            return "Missing"
        elif x_frame_options.lower() not in ['deny', 'sameorigin']:
            description = f"X-Frame-Options header is insecure: {x_frame_options}"
            store_vulnerability(url, "X-Frame-Options Insecure", description)
            return f"Insecure: {x_frame_options}"
        else:
            return f"Secure: {x_frame_options}"
    except Exception as e:
        return None


def check_strict_transport_security(url):
    try:
        response = requests.get(url, verify=True)  # Ensure we are making an HTTPS request
        hsts_header = response.headers.get('Strict-Transport-Security', '')

        if not hsts_header:
            description = "Strict-Transport-Security header is missing."
            store_vulnerability(url, "HSTS Missing", description)
            return "Missing"
        else:
            # Check if max-age directive is properly configured
            max_age = None
            parts = hsts_header.split(';')
            for part in parts:
                if 'max-age' in part.lower():
                    try:
                        max_age = int(part.split('=')[1].strip())
                    except ValueError:
                        pass

            if max_age is None or max_age < 31536000:  # 1 year in seconds
                description = f"Strict-Transport-Security header is insecure: {hsts_header}"
                store_vulnerability(url, "HSTS Insecure", description)
                return f"Insecure: {hsts_header}"
            else:
                return f"Secure: {hsts_header}"
    except Exception as e:
        return None


def check_x_xss_protection(url):
    try:
        response = requests.get(url)

        # Check if X-XSS-Protection header is present
        x_xss_protection = response.headers.get('X-XSS-Protection', '')

        if not x_xss_protection:
            description = "X-XSS-Protection header is missing."
            store_vulnerability(url, "X-XSS-Protection Missing", description)
            return "Missing"
        elif x_xss_protection.lower() not in ['0', '1; mode=block']:
            description = f"X-XSS-Protection header is insecure: {x_xss_protection}"
            store_vulnerability(url, "X-XSS-Protection Insecure", description)
            return f"Insecure: {x_xss_protection}"
        else:
            return f"Secure: {x_xss_protection}"
    except Exception as e:
        return None


# Function to check for improper error handling vulnerability
def check_improper_error_vulnerability(url):
    try:
        # Requesting a non-existent page to provoke an error
        response = requests.get(f"{url}/non_existent_page")

        # Check the status code for error (404)
        if response.status_code == 404:
            error_message = response.text

            # Check for sensitive information in the error message
            # You can adjust the keywords based on what you consider sensitive information
            sensitive_keywords = ['stack trace', 'database', 'password', 'SQL', 'Exception']
            if any(keyword in error_message for keyword in sensitive_keywords):
                description = "Improper error handling detected: sensitive information disclosed."
                store_vulnerability(url, "Improper Error Handling", description)
                return "Improper Error Handling: Sensitive information disclosed."
            else:
                return "Error handling appears secure."
        else:
            return "No error (404) response received."
    except Exception as e:
        return f"Error during request: {str(e)}"

#Check CSP Header
def check_csp_vulnerability(url):
    try:
        response = requests.get(url)

        # Check if Content-Security-Policy header is present
        csp = response.headers.get('Content-Security-Policy', '')

        if not csp:
            description = "Content-Security-Policy header is missing."
            store_vulnerability(url, "CSP Missing", description)
            return "Missing"

        # Check for insecure configurations in CSP
        insecure_directives = ['unsafe-inline', 'unsafe-eval']
        if any(directive in csp for directive in insecure_directives):
            description = f"Insecure CSP configuration found: {csp}"
            store_vulnerability(url, "Insecure CSP", description)
            return f"Insecure: {csp}"

        return f"Secure: {csp}"
    except Exception as e:
        return None


# Function to check for weak SSL/TLS ciphers
def check_weak_ssl_tls_ciphers(url):
    try:
        if url.startswith("http://"):
            url = url[7:]
        elif url.startswith("https://"):
            url = url[8:]

            # Split hostname and port (if provided)
        if ":" in url:
            host, port = url.split(":")
            port = int(port)  # Ensure port is an integer
        else:
            host, port = url, 443  # Default to port 443 if no port is specified

        context = ssl.create_default_context()
        # Disable certain ciphers for testing
        context.set_ciphers('ALL:@SECLEVEL=0')  # Weak ciphers
        sock = socket.create_connection((host, int(port)))
        ssock = context.wrap_socket(sock, server_hostname=host)

        # Get the cipher being used
        cipher = ssock.cipher()

        # Check if the cipher is weak
        if cipher:
            cipher_name, cipher_version, cipher_bits = cipher
            weak_ciphers = [
                'RC4', '3DES', 'DES', 'NULL', 'EXP', 'EXPORT', 'ANON',
                'WEAK', 'LOW', 'MEDIUM', 'SHA1', 'RC2', 'SEED'
            ]

            if any(weak in cipher_name for weak in weak_ciphers) or cipher_bits < 128:
                description = f"Weak SSL/TLS cipher detected: {cipher_name}, strength: {cipher_bits} bits."
                store_vulnerability(url, "Weak SSL/TLS Cipher", description)
                return f"Weak: {cipher_name}, strength: {cipher_bits} bits."
            else:
                return f"Secure cipher: {cipher_name}, strength: {cipher_bits} bits."

        return "No cipher information retrieved."
    except Exception as e:
        return f"Error during SSL/TLS check: {str(e)}"


#   check_directory_listing
def check_directory_listing(url):
    common_directories = ['/', '/images/', '/css/', '/js/', '/uploads/', '/admin/', '/backup/','/assets/']
    try:
        for directory in common_directories:
            test_url = f"{url}{directory}"
            response = requests.get(test_url)
            if "Index of" in response.text or "Parent Directory" in response.text:
                description = f"Directory Listing Enabled on {test_url}"
                store_vulnerability(test_url, "Directory Listing", description)
                return test_url
        return None
    except Exception as e:
        return None


# Function to check website SSL certificate
def check_ssl_certificate(url):
    try:
        if url.startswith("http://"):
            url = url[7:]
        elif url.startswith("https://"):
            url = url[8:]

            # Split hostname and port (if provided)
        if ":" in url:
            host, port = url.split(":")
            port = int(port)  # Ensure port is an integer
        else:
            host, port = url, 443  # Default to port 443 if no port is specified
        # Create a connection to the server
        context = ssl.create_default_context()
        with socket.create_connection((host, port)) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                # Get the SSL certificate
                cert = ssock.getpeercert()

                # Extract the certificate details
                subject = dict(x[0] for x in cert['subject'])
                issued_to = subject.get("commonName")
                issuer = dict(x[0] for x in cert['issuer']).get("commonName")
                not_before = datetime.strptime(cert['notBefore'], '%b %d %H:%M:%S %Y %Z')
                not_after = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                now = datetime.utcnow()

                # Check for certificate expiration
                if now > not_after:
                    description = f"Certificate expired on {not_after}."
                    store_vulnerability(url, "SSL Certificate Expired", description)
                    return f"SSL Certificate expired on {not_after}."

                # Check for valid time range
                if now < not_before:
                    description = f"Certificate is not valid until {not_before}."
                    store_vulnerability(url, "SSL Certificate Not Valid Yet", description)
                    return f"SSL Certificate not valid until {not_before}."

                # Display certificate details
                cert_info = (f"SSL Certificate Information:\n"
                             f"Issued To: {issued_to}\n"
                             f"Issuer: {issuer}\n"
                             f"Valid From: {not_before}\n"
                             f"Valid Until: {not_after}")
                return cert_info

    except ssl.SSLCertVerificationError as e:
        description = f"SSL verification error: {str(e)}"
        store_vulnerability(url, "SSL Verification Error", description)
        return f"SSL verification error: {str(e)}"
    except Exception as e:
        return f"Error checking SSL certificate: {str(e)}"
# PyQt5 Application with GUI
class VAPTApp(QtWidgets.QMainWindow):
    def __init__(self):
        super(VAPTApp, self).__init__()
        self.apply_stylesheet()
        self.initUI()

    # CSS
    def apply_stylesheet(self):
        """Load and apply the external QSS stylesheet."""
        file = QFile("style.qss")
        if file.open(QFile.ReadOnly | QFile.Text):
            stream = QTextStream(file)
            self.setStyleSheet(stream.readAll())
        file.close()
    def initUI(self):
        self.setWindowTitle('VAPT Tool')
        self.setGeometry(450, 200, 800, 600)

        # URL input label and textbox
        self.lb_head = QtWidgets.QLabel('VAPT APP', self)
        self.lb_head.setObjectName("frame_label_main")
        self.lb_head.setGeometry(300, 20, 150, 50)

        # URL input label and textbox
        self.url_label = QtWidgets.QLabel('Enter URL:', self)
        self.url_label.setObjectName("common_label_main")
        self.url_label.setGeometry(50, 90, 150, 50)

        self.url_input = QtWidgets.QLineEdit(self)
        self.url_input.setGeometry(180, 90, 600, 50)
        self.url_input.setObjectName("common_input_main")


        # Button to start scanning the provided URL
        self.scan_button = QtWidgets.QPushButton('Scan for Vulnerabilities', self)
        self.scan_button.setGeometry(50, 200, 230, 40)
        self.scan_button.clicked.connect(self.scan_url)
        self.scan_button.setObjectName("common_button_main")

        # Button to show vulnerabilities stored in the database
        self.show_vuln_button = QtWidgets.QPushButton('Show Vulnerabilities', self)
        self.show_vuln_button.setGeometry(50, 300, 230, 40)
        self.show_vuln_button.clicked.connect(self.show_vulnerabilities)
        self.show_vuln_button.setObjectName("common_button_main")

        # Button to export vulnerabilities to CSV
        self.export_button = QtWidgets.QPushButton('Export to CSV', self)
        self.export_button.setGeometry(50, 390, 230, 40)
        self.export_button.clicked.connect(self.export_to_csv)
        self.export_button.setObjectName("common_button_main")

        # List widget to display vulnerabilities
        self.vuln_list = QtWidgets.QListWidget(self)
        self.vuln_list.setGeometry(300, 160, 450, 400)

    # Function to scan the provided URL
    def scan_url(self):
        url = self.url_input.text()
        if url:
            # Perform SQL Injection test
            if test_sql_injection(url):
                QtWidgets.QMessageBox.information(self, "Scan Complete",
                                                  "Vulnerabilities found and stored in the database.")


            # Perform banner grabbing on common ports (HTTP 80, FTP 21, etc.)
            common_ports = [80, 21, 22, 25, 443]  # Add more as necessary
            for port in common_ports:
                banner = banner_grabbing(url, port)
                if banner:
                    QtWidgets.QMessageBox.information(self, "Banner Grabbing",
                                                      f"Banner detected on port {port}: {banner}")
                else:
                    QtWidgets.QMessageBox.information(self, "Banner Grabbing", f"No banner on port {port}")

            #HSTS Header
            strict_policy_status = check_strict_transport_security(url)
            if strict_policy_status == "Missing":
                QtWidgets.QMessageBox.warning(self, "Strict-Transport-Policy",
                                              "Strict-Transport-Policy header is missing.")
            else:
                QtWidgets.QMessageBox.information(self, "Strict-Transport-Policy",
                                                  f"Strict-Transport-Policy header status: {strict_policy_status}")

            # Check for weak SSL/TLS ciphers vulnerability
            weak_ssl_status = check_weak_ssl_tls_ciphers(url)
            if "Weak" in weak_ssl_status:
                QtWidgets.QMessageBox.warning(self, "Weak SSL/TLS Cipher", weak_ssl_status)
            else:
                QtWidgets.QMessageBox.information(self, "Weak SSL/TLS Cipher", weak_ssl_status)

            #SSL Check
            ssl_info = check_ssl_certificate(url)
            if ssl_info:
                QtWidgets.QMessageBox.warning(self, "SSL Details", ssl_info)
            #CSP Check
            csp_status = check_csp_vulnerability(url)
            if csp_status == "Missing":
                QtWidgets.QMessageBox.warning(self, "CSP Vulnerability", "Content-Security-Policy header is missing.")
            elif "Insecure" in csp_status:
                QtWidgets.QMessageBox.warning(self, "CSP Vulnerability", f"Insecure CSP configuration: {csp_status}")
            else:
                QtWidgets.QMessageBox.information(self, "CSP Vulnerability",
                                                  f"Content-Security-Policy status: {csp_status}")

            #Improper Error Handling
            improper_error_status = check_improper_error_vulnerability(url)
            if "Improper Error Handling" in improper_error_status:
                QtWidgets.QMessageBox.warning(self, "Improper Error Handling", improper_error_status)
            else:
                QtWidgets.QMessageBox.information(self, "Improper Error Handling", improper_error_status)

            # XSS-Protection Header
            x_xss_status = check_x_xss_protection(url)
            if x_xss_status == "Missing":
                QtWidgets.QMessageBox.warning(self, "X-XSS-Protection", "X-XSS-Protection header is missing.")
            elif "Insecure" in x_xss_status:
                QtWidgets.QMessageBox.warning(self, "X-XSS-Protection", f"Insecure X-XSS-Protection: {x_xss_status}")
            else:
                QtWidgets.QMessageBox.information(self, "X-XSS-Protection", "X-XSS-Protection header is secure.")


            # Check for server version disclosure in the HTTP headers
            server_info = check_server_version_disclosure(url)
            if server_info:
                QtWidgets.QMessageBox.information(self, "Server Version Disclosure",
                                                  f"Server info found: {server_info}")
            else:
                QtWidgets.QMessageBox.information(self, "Server Version Disclosure",
                                                  "No server version disclosure found.")

            # X-FRAME Header
            x_frame_status = check_x_frame_options(url)
            if x_frame_status == "Missing":
                QtWidgets.QMessageBox.warning(self, "X-Frame-Options", "X-Frame-Options header is missing.")
            elif "Insecure" in x_frame_status:
                QtWidgets.QMessageBox.warning(self, "X-Frame-Options", f"Insecure X-Frame-Options: {x_frame_status}")
            else:
                QtWidgets.QMessageBox.information(self, "X-Frame-Options", "X-Frame-Options header is secure.")

            # Vulnerable Methods
            found_methods = check_vulnerable_methods(url)
            if found_methods:
                QtWidgets.QMessageBox.information(self, "Vulnerable HTTP Methods",
                                                  f"Vulnerable methods found: {', '.join(found_methods)}")
            else:
                QtWidgets.QMessageBox.information(self, "Vulnerable HTTP Methods", "No vulnerable methods found.")

            # Check for directory listing
            directory_listing = check_directory_listing(url)
            if directory_listing:
                QtWidgets.QMessageBox.information(self, "Directory Listing",
                                                  f"Directory listing detected at: {directory_listing}")
            else:
                QtWidgets.QMessageBox.information(self, "Directory Listing", "No directory listing found.")

        else:
            QtWidgets.QMessageBox.warning(self, "Input Error", "Please enter a valid URL or IP.")

    # Function to show vulnerabilities from the database
    def show_vulnerabilities(self):
        self.vuln_list.clear()
        conn = sqlite3.connect('vulnerabilities.db')
        c = conn.cursor()
        c.execute("SELECT url, vulnerability_type, description FROM vulnerabilities")
        rows = c.fetchall()
        for row in rows:
            self.vuln_list.addItem(f"URL: {row[0]} | Type: {row[1]} | Description: {row[2]}")
        conn.close()

    # Function to export vulnerabilities to CSV
    def export_to_csv(self):
        conn = sqlite3.connect('vulnerabilities.db')
        df = pd.read_sql_query("SELECT * FROM vulnerabilities", conn)
        df.to_csv('vulnerabilities_report.csv', index=False)
        conn.close()
        QtWidgets.QMessageBox.information(self, "Export", "Exported to vulnerabilities_report.csv")



if __name__ == "__main__":
    import sys

    init_db()  # Initialize the database on start
    app = QtWidgets.QApplication(sys.argv)
    window = VAPTApp()
    window.show()
    sys.exit(app.exec_())
