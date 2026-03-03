import subprocess
import logging
import os

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

class Tool:
    """Clase base para las herramientas."""
    def __init__(self, name):
        self.name = name

    def execute(self, *args, **kwargs):
        raise NotImplementedError

class NmapTool(Tool):
    def __init__(self):
        super().__init__("nmap")

    def execute(self, target):
        """Ejecuta un escaneo de red con Nmap."""
        logging.info(f"Executing Nmap on {target}")
        try:
            result = subprocess.run(["nmap", "-F", target], capture_output=True, text=True, check=True, timeout=300)
            logging.info(f"Nmap scan completed for {target}")
            return result.stdout, None
        except subprocess.TimeoutExpired:
            logging.warning(f"Nmap scan on {target} timed out.")
            return None, "Nmap scan timed out and was killed."
        except subprocess.CalledProcessError as e:
            logging.error(f"Nmap scan failed for {target}: {e.stderr}")
            return None, e.stderr

class NiktoTool(Tool):
    def __init__(self):
        super().__init__("nikto")

    def execute(self, target):
        """Ejecuta un escaneo de vulnerabilidades web con Nikto."""
        logging.info(f"Executing Nikto on {target}")
        try:
            # Lanzamos Nikto en segundo plano
            process = subprocess.Popen(["nikto", "-h", target], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            
            # Esperamos 60 segundos
            try:
                stdout, stderr = process.communicate(timeout=60)
                logging.info(f"Nikto scan completed for {target}")
                return stdout, stderr
            except subprocess.TimeoutExpired:
                logging.warning(f"Nikto scan timed out for {target}. Killing process.")
                # Matamos el proceso y todos sus hijos
                subprocess.run(["pkill", "-P", str(process.pid)])
                # Forzamos la terminación por si acaso
                process.kill()
                return None, "Nikto scan timed out and was killed."

        except Exception as e:
            logging.error(f"Nikto scan failed for {target}: {e}")
            return None, str(e)


class TestsslTool(Tool):
    def __init__(self):
        super().__init__("testssl")
        # Obtener la ruta absoluta al directorio del script actual
        script_dir = os.path.dirname(os.path.abspath(__file__))
        # Construir la ruta absoluta a testssl.sh
        self.testssl_path = os.path.join(script_dir, 'testssl.sh', 'testssl.sh')


    def execute(self, target, port="443"):
        """Ejecuta un análisis SSL/TLS en el objetivo y puerto especificados."""
        logging.info(f"Executing testssl.sh on {target}:{port}")
        command = [self.testssl_path, "--quiet", "--color", "0", f"{target}:{port}"]
        try:
            result = subprocess.run(command, capture_output=True, text=True, timeout=300, check=True)
            logging.info(f"testssl.sh scan completed for {target}:{port}")
            return result.stdout, None
        except subprocess.TimeoutExpired:
            logging.warning(f"testssl.sh scan on {target}:{port} timed out.")
            return None, "testssl.sh scan timed out and was killed."
        except subprocess.CalledProcessError as e:
            logging.error(f"testssl.sh failed with return code {e.returncode}: {e.stderr}")
            return None, e.stderr
        except FileNotFoundError:
            msg = "testssl.sh not found. Please ensure ./testssl.sh/testssl.sh exists."
            logging.error(msg)
            return None, msg
        except Exception as e:
            logging.error(f"An error occurred while running testssl.sh: {e}")
            return None, str(e)


import importlib
from phishing_email_analyzer import PhishingEmailAnalyzer

class PhishingAnalyzerTool(Tool):
    def __init__(self):
        super().__init__("phishing_analyzer")
        logging.info("Initializing PhishingAnalyzerTool")
        self.analyzer = None
        try:
            import phishing_email_analyzer
            import importlib
            importlib.reload(phishing_email_analyzer)
            self.analyzer = phishing_email_analyzer.PhishingEmailAnalyzer()
            logging.info("PhishingAnalyzerTool initialized successfully")
        except Exception as e:
            logging.error(f"Failed to initialize PhishingAnalyzerTool: {e}", exc_info=True)
            # self.analyzer is already None

    def execute(self, email_content):
        """Analiza el contenido de un correo electrónico en busca de phishing."""
        logging.info("Executing Phishing Analyzer")
        if self.analyzer is None:
            msg = "PhishingAnalyzerTool not initialized. Check for initialization errors."
            logging.error(msg)
            return False, 0, [msg]
        try:
            analysis_result = self.analyzer.analyze(email_content)
            logging.info(f"Phishing analysis result: {analysis_result}")
            if analysis_result is None:
                msg = "Phishing analysis failed: analyzer returned None."
                logging.error(msg)
                return False, 0, [msg]

            is_phishing, score, reasons = analysis_result
            logging.info("Phishing analysis completed.")
            return is_phishing, score, reasons
        except Exception as e:
            logging.error(f"Phishing analysis failed: {e}", exc_info=True)
            return False, 0, [f"Phishing analysis failed: {e}"]