import re
import json
from email import message_from_string
from llm_analyzer import LLMAnalyzer
from header_analyzer import HeaderAnalyzer
import os

class PhishingEmailAnalyzer:
    def __init__(self, config_path="config.json"):
        script_dir = os.path.dirname(os.path.abspath(__file__))
        config_path = os.path.join(script_dir, config_path)
        with open(config_path, "r") as f:
            self.config = json.load(f)
        self.score_threshold = self.config["phishing_score_threshold"]
        self.suspicious_keywords = self.config["suspicious_keywords"]
        self.suspicious_domains = self.config["suspicious_domains"]
        self.llm_analyzer = LLMAnalyzer(self.config["venice_api_key"], self.config["venice_base_url"], self.config["llm_suspicious_score"])
        self.header_analyzer = HeaderAnalyzer(self.config)

    def analyze(self, email_content):
        """Analiza un correo electrónico para determinar si es un intento de phishing y asigna una puntuación de riesgo."""
        score = 0
        reasons = []

        try:
            msg = message_from_string(email_content)
        except Exception as e:
            return False, 0, f"Error al analizar el correo electrónico: {e}"

        # 1. Analizar cabeceras con HeaderAnalyzer
        try:
            header_score, header_reasons = self.header_analyzer.analyze_headers(msg)
            score += header_score
            reasons.extend(header_reasons)
        except Exception as e:
            return False, 0, f"Error al analizar el correo electrónico: {e}"

        # 2. Analizar el cuerpo del correo
        email_body = ""
        if msg.is_multipart():
            for part in msg.walk():
                content_type = part.get_content_type()
                if "text/plain" in content_type or "text/html" in content_type:
                    try:
                        body_content = part.get_payload(decode=True).decode(part.get_content_charset() or 'utf-8', errors='ignore')
                        email_body += body_content
                    except Exception:
                        continue
        else:
            try:
                email_body = msg.get_payload(decode=True).decode(msg.get_content_charset() or 'utf-8', errors='ignore')
            except Exception:
                pass

        if not email_body:
            reasons.append("El cuerpo del correo electrónico está vacío o no se pudo leer.")
        else:
            llm_score, llm_reasons = self.llm_analyzer.analyze_content(email_body)
            if llm_score > 0:
                score += llm_score
                reasons.extend(llm_reasons)
            
            score, reasons = self.analyze_body(email_body, score, reasons)

        # Determinar si es phishing en función de la puntuación
        is_phishing = score >= self.score_threshold

        if not reasons:
            reasons.append("No se encontró contenido sospechoso.")

        result = (is_phishing, score, reasons)
        # logging.debug(f"PhishingEmailAnalyzer.analyze returning: {result}")
        return result

    def analyze_body(self, body, score, reasons):
        # Analizar palabras clave sospechosas
        for keyword in self.suspicious_keywords:
            if keyword in body.lower():
                score += 10
                reasons.append(f"Contenido sospechoso (+10 puntos): Contiene la palabra clave '{keyword}'.")

        # Analizar enlaces sospechosos
        urls = re.findall(r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\(\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+', body)
        for url in urls:
            domain = self.extract_domain_from_url(url)
            if domain in self.suspicious_domains:
                score += 50
                reasons.append(f"Enlace sospechoso (+50 puntos): El enlace apunta a un dominio sospechoso conocido ({domain}).")
        return score, reasons

    def extract_domain_from_url(self, url):
        """Extrae el dominio de una URL."""
        match = re.search(r'https?://([^/]+)', url)
        if match:
            return match.group(1)
        return None