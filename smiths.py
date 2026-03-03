import pymcp
import json
import time
import logging
import subprocess
import nlp_parser
from urllib.parse import urlparse
from llm_analyzer import LLMAnalyzer
from phishing_email_analyzer import PhishingEmailAnalyzer
from tools import NmapTool, NiktoTool, TestsslTool, PhishingAnalyzerTool
from exploit_tool import ExploitTool
import os

class MCP_Hacker_Agent:
    def __init__(self, config_path="config.json"):
        script_dir = os.path.dirname(os.path.abspath(__file__))
        config_path = os.path.join(script_dir, config_path)
        with open(config_path, "r") as f:
            self.config = json.load(f)

        self.mcp = pymcp.MCPClient(self.config["mcp_server"], self.config["mcp_port"])
        self.mcp.connect()
        self.llm_analyzer = LLMAnalyzer(self.config["venice_api_key"], self.config["venice_base_url"], self.config["llm_suspicious_score"])
        self.phishing_analyzer = PhishingEmailAnalyzer()
        self.tools = self.load_tools(self.config["tools"])

        logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

    def load_tools(self, tool_names):
        """Carga las herramientas especificadas en la configuración."""
        tools = {}
        tool_classes = {
            "nmap": NmapTool,
            "nikto": NiktoTool,
            "testssl": TestsslTool,
            "phishing_analyzer": PhishingAnalyzerTool,
            "exploit_tool": ExploitTool
        }
        for name in tool_names:
            if name in tool_classes:
                if name == "exploit_tool":
                    tools[name] = tool_classes[name](self.config)
                else:
                    tools[name] = tool_classes[name]()
        return tools

    def interpret_mission(self, mission):
        """Interpreta una misión y la procesa dinámicamente."""
        logging.info(f"Interpretando la misión: {mission}")
        try:
            self.process_mission(mission)
        except Exception as e:
            logging.error(f"Error procesando la misión: {e}", exc_info=True)

    def process_mission(self, mission):
        """Procesa una misión dinámicamente usando un ciclo de Planificación-Ejecución-Análisis."""
        logging.info(f"Procesando dinámicamente la misión: {mission}")

        # Extraer hostname si la misión contiene una URL o es una IP
        mission_details = mission.get('mission_details', {})
        if isinstance(mission_details, dict) and 'target' in mission_details:
            target = mission_details['target']
            try:
                # Si el target es una URL, extraemos el hostname. Si es una IP, la usamos directamente.
                parsed_url = urlparse(target)
                if parsed_url.hostname:
                    mission_details['hostname'] = parsed_url.hostname
                else:
                    # Asumimos que es una IP o un hostname sin scheme
                    mission_details['hostname'] = target
            except Exception as e:
                logging.warning(f"No se pudo procesar el objetivo '{target}': {e}. Usando el target directamente.")
                mission_details['hostname'] = target

        # 1. Planificación
        plan = self.plan_step(mission)
        if not plan:
            logging.error("No se pudo generar un plan para la misión. Abortando.")
            return

        # 2. Ejecución
        execution_results = self.execute_step(plan)

        # 3. Análisis y Reporte
        self.analyze_and_report_step(mission, execution_results)

    def plan_step(self, mission):
        """Genera un plan de ejecución para una misión usando el LLM."""
        logging.info("Generando plan para la misión...")

        mission_type = mission.get('mission_type')
        mission_details = mission.get('mission_details')

        tool_descriptions = {
            "nmap": "Escanea puertos y servicios en un host. Args: [target_hostname]",
            "nikto": "Escanea vulnerabilidades en servidores web. Args: [target_hostname]",
            "testssl": "Analiza la configuración SSL/TLS de un servidor. Args: [target_hostname, port]",
            "phishing_analyzer": "Analiza el contenido de un correo electrónico en busca de phishing. Args: [email_content_string]",
            "exploit_tool": "Busca y ejecuta exploits para un CVE específico. Args: [cve_id]"
        }

        prompt = f"""        Eres un agente de hacking ético. Tu tarea es generar un plan de ataque para la siguiente misión:

        Misión: {mission_type}
        Detalles: {mission_details}

        El plan debe ser una lista de pasos en formato JSON. Cada paso debe especificar la 'tool' a utilizar y los 'args' necesarios. 
        Usa el 'hostname' de los detalles de la misión como objetivo para las herramientas de red.

        Herramientas disponibles:
        {json.dumps(tool_descriptions, indent=2)}

        Ejemplo de plan para 'analyze_web_vulnerability':
        {{
            "steps": [
                {{"tool": "nmap", "args": ["{mission_details.get('hostname', '<target_hostname>')}"]}},
                {{"tool": "nikto", "args": ["{mission_details.get('hostname', '<target_hostname>')}"]}}
            ]
        }}

        Ejemplo de plan para 'vulnerability_exploitation':
        {{
            "steps": [
                {{"tool": "exploit_tool", "args": ["{mission_details.get('cve_id', '<cve_id>')}"]}}
            ]
        }}
        """

        try:
            plan_str = self.llm_analyzer.generate_text(prompt, max_tokens=500)
            
            # Limpiar la respuesta del LLM
            if plan_str.startswith("```json"):
                plan_str = plan_str[7:-4]

            logging.info(f"Respuesta del LLM (plan crudo): {plan_str}")
            plan = json.loads(plan_str)
            logging.info(f"Plan generado: {plan}")
            return plan
        except Exception as e:
            logging.error(f"Error generando el plan: {e}", exc_info=True)
            return None

    def execute_step(self, plan):
        """Ejecuta los pasos definidos en un plan."""
        logging.info("Ejecutando el plan...")
        results = []
        for step in plan.get("steps", []):
            tool_name = step.get("tool")
            args = step.get("args")
            if tool_name in self.tools:
                logging.info(f"Ejecutando la herramienta: {tool_name} con los argumentos: {args}")
                try:
                    if tool_name == "phishing_analyzer":
                        is_phishing, score, reasons = self.tools[tool_name].execute(args[0])
                        stdout = f"Es phishing: {is_phishing}, Puntuación: {score}, Razones: {reasons}"
                        stderr = None
                    else:
                        stdout, stderr = self.tools[tool_name].execute(*args)
                    results.append({"tool": tool_name, "stdout": stdout, "stderr": stderr})
                except Exception as e:
                    logging.error(f"Error ejecutando la herramienta {tool_name}: {e}", exc_info=True)
                    results.append({"tool": tool_name, "stdout": None, "stderr": str(e)})
            else:
                logging.warning(f"Herramienta no encontrada en el plan: {tool_name}")
        logging.info("Plan ejecutado.")
        return results

    def analyze_and_report_step(self, mission, results):
        """Analiza los resultados de la ejecución, decide los siguientes pasos y genera un informe."""
        logging.info("Analizando resultados y generando informe...")
        
        full_text_for_analysis = ""
        for result in results:
            full_text_for_analysis += f"Tool: {result['tool']}\nStdout: {result['stdout']}\nStderr: {result['stderr']}\n\n"

        prompt = f"""
        Eres un analista de seguridad experto. Analiza los siguientes resultados de un escaneo de vulnerabilidades y proporciona:
        1. Un resumen ejecutivo de los hallazgos.
        2. Una evaluación de si las vulnerabilidades encontradas son explotables.
        3. Una recomendación sobre si la misión debe ser escalada a un analista humano para una investigación más profunda.

        Resultados del escaneo:
        {full_text_for_analysis}
        """

        analysis_summary = self.llm_analyzer.summarize_text(
            full_text_for_analysis,
            prompt
        )

        # Generar informe individual
        mission_id = mission.get('mission_id', int(time.time()))
        mission_type = mission.get('mission_type', 'unknown')
        timestamp = time.strftime("%Y%m%d-%H%M%S")
        report_path = f"report_{mission_type}_{timestamp}.md"
        
        # Añadir lógica para el score de explotabilidad
        exploitability_score, exploitability_conditions = self.calculate_exploitability(full_text_for_analysis)

        with open(report_path, "w") as f:
            f.write(f"# Informe de Misión: {mission.get('mission_type')}\n\n")
            f.write(f"**Objetivo:** {mission.get('mission_details')}\n\n")
            f.write(f"**Resumen del Análisis:**\n{analysis_summary}\n\n")
            f.write(f"**Puntuación de Explotabilidad:** {exploitability_score}/100\n")
            f.write(f"**Condiciones para la Explotación:** {exploitability_conditions}\n\n")
            f.write("**Log de Acciones del Agente:**\n")
            for result in results:
                f.write(f"- Herramienta: {result['tool']}\n")
                if result.get('stdout'):
                    f.write(f"  - Salida: {result['stdout']}\n")
                if result.get('stderr'):
                    f.write(f"  - Errores: {result['stderr']}\n")
            f.write("\n**Resultados Detallados:**\n")
            f.write(f"```\n{full_text_for_analysis}\n```")

        logging.info(f"Informe guardado en: {report_path}")
        self.mcp.send_result({"status": "completed", "report_path": report_path, "summary": analysis_summary})

    def calculate_exploitability(self, analysis_results):
        """
        Calcula un score de explotabilidad y las condiciones basadas en los resultados del análisis.
        Esta es una implementación básica y puede ser expandida.
        """
        score = 0
        conditions = "No se han identificado condiciones específicas de explotación."

        # Lógica simple para puntuar basado en palabras clave
        if "vulnerable" in analysis_results.lower():
            score += 20
        if "exploit available" in analysis_results.lower():
            score += 40
        if "remote code execution" in analysis_results.lower():
            score += 50
        if "denial of service" in analysis_results.lower():
            score += 30
        if "successful" in analysis_results.lower():
            score += 60

        # Ajustar score máximo a 100
        score = min(score, 100)

        if score > 70:
            conditions = "La explotación es altamente probable y podría ser llevada a cabo por atacantes con conocimientos técnicos moderados. Se requiere atención inmediata."
        elif score > 40:
            conditions = "La explotación es posible, pero puede requerir condiciones específicas o un atacante con habilidades avanzadas. Se recomienda una investigación más profunda."
        elif score > 0:
            conditions = "La explotación es poco probable, pero no imposible. Se deben aplicar parches y seguir las recomendaciones de seguridad."

        return score, conditions

    def listen_for_missions(self):
        """Recibe mensajes del servidor MCP y los procesa."""
        try:
            while True:
                logging.info("Checking for new missions...")
                message = self.mcp.receive()
                if message:
                    logging.info(f"Mission file found, content: {message}")
                    self.interpret_mission(message)
                time.sleep(0.1)
        except KeyboardInterrupt:
            logging.info("Agent interrupted. Disconnecting...")
        finally:
            self.mcp.disconnect()

if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="MCP Hacker Agent")
    parser.add_argument("--mission", type=str, help="Path to the mission JSON file")
    args = parser.parse_args()

    agent = MCP_Hacker_Agent()

    if args.mission:
        try:
            with open(args.mission, 'r') as f:
                mission_json = json.load(f)
            agent.interpret_mission(mission_json)
        except FileNotFoundError:
            print(f"Error: Mission file not found at {args.mission}")
        except json.JSONDecodeError:
            print("Error: Invalid JSON format in mission file")
    else:
        agent.receive_messages()