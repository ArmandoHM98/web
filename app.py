import os
import subprocess
import sqlite3
from flask import Flask, render_template, request, jsonify, send_file
import datetime
from jinja2 import Environment, FileSystemLoader
import logging
import time
import shutil
import csv
import json

# Configurar logging
logging.basicConfig(level=logging.DEBUG, format='%(asctime)s - %(levelname)s - %(message)s')

app = Flask(__name__)

# --- Rutas de Archivos ---
AUTOPSY_EXE = r"C:\Program Files\Autopsy-4.22.1\bin\autopsy64.exe"
CASE_BASE_DIR = r"C:\autopsy_cases"
UPLOAD_FOLDER = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'uploads')
REPORT_FOLDER = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'reports')

# Configuración de carpetas
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(CASE_BASE_DIR, exist_ok=True)
os.makedirs(REPORT_FOLDER, exist_ok=True)

# Módulos de análisis recomendados
INGEST_MODULES = [
    "HashLookupModule", "EmailParserModule", "EncryptionDetectionModule",
    "FileTypeIdentificationModule", "ExtensionMismatchModule", 
    "KeywordSearchModule", "EXIFParserModule", "RecentActivityModule",
    "WebHistoryModule", "RegistryModule", "InterestingFilesModule"
]

def ejecutar_comando_autopsy(comando, timeout=7200):
    """Ejecuta comando de Autopsy con timeout y control de errores"""
    try:
        logging.info(f"Ejecutando comando: {comando}")
        proceso = subprocess.Popen(
            comando,
            shell=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True
        )
        
        stdout, stderr = proceso.communicate(timeout=timeout)
        
        if proceso.returncode == 0:
            logging.info("Comando ejecutado exitosamente")
            return True, stdout
        else:
            logging.error(f"Error en comando: {stderr}")
            return False, stderr
            
    except subprocess.TimeoutExpired:
        proceso.kill()
        logging.error("Tiempo de análisis excedido")
        return False, "Timeout: El análisis tardó demasiado tiempo"
    except Exception as e:
        logging.error(f"Error inesperado: {str(e)}")
        return False, str(e)

def analizar_imagen(ruta_imagen, nombre_caso):
    """Función principal para análisis forense"""
    try:
        # 1. Crear caso
        comando_crear = f'"{AUTOPSY_EXE}" --console suppress --nosplash --caseDir "{CASE_BASE_DIR}" --caseName "{nombre_caso}" --dataSourcePath "{ruta_imagen}" --createCase'
        exito, resultado = ejecutar_comando_autopsy(comando_crear, timeout=1800)
        
        if not exito:
            return False, f"Error al crear caso: {resultado}"
        
        # 2. Ejecutar módulos de análisis
        modulos = ",".join(INGEST_MODULES)
        comando_analizar = f'"{AUTOPSY_EXE}" --console suppress --nosplash --caseDir "{CASE_BASE_DIR}" --caseName "{nombre_caso}" --addIngestModules "{modulos}" --runIngestModules'
        exito, resultado = ejecutar_comando_autopsy(comando_analizar, timeout=10800)  # 3 horas
        
        if not exito:
            return False, f"Error en análisis: {resultado}"
        
        return True, "Análisis completado exitosamente"
        
    except Exception as e:
        logging.error(f"Error en análisis: {str(e)}")
        return False, str(e)

def extraer_datos_autopsy(case_id):
    """Extrae datos directamente de la base de datos de Autopsy"""
    try:
        case_path = os.path.join(CASE_BASE_DIR, case_id)
        db_path = os.path.join(case_path, "AutopsyCase.db")
        
        if not os.path.exists(db_path):
            return {"error": "Base de datos no encontrada", "caso": case_id}
        
        conn = sqlite3.connect(db_path)
        cursor = conn.cursor()
        
        # Consultas para datos forenses
        datos = {
            "caso": case_id,
            "fecha_analisis": datetime.datetime.now().strftime("%d/%m/%Y %H:%M:%S"),
            "archivos": [],
            "eventos": [],
            "estadisticas": {}
        }
        
        # Obtener archivos analizados
        try:
            cursor.execute("SELECT name, size, mime_type FROM files LIMIT 200")
            archivos = cursor.fetchall()
            datos["archivos"] = [{"nombre": row[0], "tamaño": row[1], "tipo": row[2]} for row in archivos]
            datos["estadisticas"]["total_archivos"] = len(archivos)
        except Exception as e:
            datos["archivos"] = [{"error": f"No se pudieron obtener archivos: {str(e)}"}]
        
        # Obtener eventos
        try:
            cursor.execute("SELECT type, timestamp, description FROM events LIMIT 100")
            eventos = cursor.fetchall()
            datos["eventos"] = [{"tipo": row[0], "timestamp": row[1], "descripcion": row[2]} for row in eventos]
            datos["estadisticas"]["total_eventos"] = len(eventos)
        except:
            datos["eventos"] = [{"error": "No se pudieron obtener eventos"}]
        
        conn.close()
        return datos
        
    except Exception as e:
        return {"error": f"Error accediendo a la base de datos: {str(e)}", "caso": case_id}

def generar_reporte_html(datos_autopsy):
    """Genera reporte HTML detallado"""
    try:
        env = Environment(loader=FileSystemLoader('templates'))
        template = env.get_template('reporte_completo.html')
        
        reporte_data = {
            "fecha": datos_autopsy.get("fecha_analisis", datetime.datetime.now().strftime("%d/%m/%Y %H:%M:%S")),
            "caso": datos_autopsy.get("caso", "Desconocido"),
            "archivos": datos_autopsy.get("archivos", []),
            "eventos": datos_autopsy.get("eventos", []),
            "estadisticas": datos_autopsy.get("estadisticas", {}),
            "error": datos_autopsy.get("error", None)
        }
        
        reporte_html = template.render(reporte_data)
        reporte_path = os.path.join(REPORT_FOLDER, f"reporte_{datos_autopsy['caso']}.html")
        
        with open(reporte_path, 'w', encoding='utf-8') as f:
            f.write(reporte_html)
        
        return reporte_path
        
    except Exception as e:
        logging.error(f"Error generando reporte HTML: {str(e)}")
        reporte_emergencia = f"""
        <html><body>
            <h1>Reporte Forense - {datos_autopsy.get('caso', 'Desconocido')}</h1>
            <p>Error generando reporte: {str(e)}</p>
            <pre>{json.dumps(datos_autopsy, indent=2, ensure_ascii=False)}</pre>
        </body></html>
        """
        reporte_path = os.path.join(REPORT_FOLDER, f"reporte_emergencia_{datos_autopsy['caso']}.html")
        with open(reporte_path, 'w', encoding='utf-8') as f:
            f.write(reporte_emergencia)
        return reporte_path

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/upload', methods=['POST'])
def upload_file():
    try:
        if 'file' not in request.files:
            return jsonify({'error': 'No se seleccionó archivo'}), 400
        
        file = request.files['file']
        if file.filename == '':
            return jsonify({'error': 'Nombre de archivo vacío'}), 400
        
        # Guardar imagen
        filename = file.filename
        filepath = os.path.join(UPLOAD_FOLDER, filename)
        file.save(filepath)
        
        # Generar nombre único para el caso
        nombre_caso = f"caso_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}"
        
        # Ejecutar análisis en segundo plano
        import threading
        thread = threading.Thread(
            target=analizar_imagen, 
            args=(filepath, nombre_caso),
            daemon=True
        )
        thread.start()
        
        return jsonify({
            'message': 'Análisis iniciado', 
            'case_id': nombre_caso,
            'status': 'processing'
        }), 202
        
    except Exception as e:
        logging.error(f"Error en upload: {str(e)}")
        return jsonify({'error': str(e)}), 500

# ✅ Ruta alternativa para compatibilidad
@app.route('/analizar_imagen', methods=['POST'])
def analizar_imagen_endpoint():
    """Endpoint alternativo para compatibilidad con el frontend"""
    return upload_file()

@app.route('/status/<case_id>')
def check_status(case_id):
    """Verificar estado del análisis"""
    case_path = os.path.join(CASE_BASE_DIR, case_id)
    if os.path.exists(case_path):
        return jsonify({
            'status': 'completed', 
            'case_id': case_id,
            'message': 'Análisis completado exitosamente'
        })
    else:
        return jsonify({
            'status': 'processing', 
            'case_id': case_id,
            'message': 'Análisis en progreso...'
        })

@app.route('/download_report/<case_id>')
def download_report(case_id):
    """Descargar reporte detallado"""
    try:
        # Extraer datos de la base de datos de Autopsy
        datos = extraer_datos_autopsy(case_id)
        
        if "error" in datos:
            logging.error(f"Error extrayendo datos: {datos['error']}")
            reporte_error = generar_reporte_html(datos)
            return send_file(reporte_error, as_attachment=True, download_name=f"reporte_error_{case_id}.html")
        
        # Generar reporte HTML detallado
        reporte_path = generar_reporte_html(datos)
        return send_file(reporte_path, as_attachment=True, download_name=f"reporte_forense_{case_id}.html")
        
    except Exception as e:
        logging.error(f"Error generando reporte: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/routes')
def show_routes():
    """Mostrar todas las rutas disponibles"""
    routes = []
    for rule in app.url_map.iter_rules():
        if 'static' not in str(rule):
            routes.append({
                'endpoint': rule.endpoint,
                'methods': list(rule.methods),
                'path': str(rule)
            })
    return jsonify(routes)

@app.route('/api/health')
def health_check():
    """Endpoint para verificar que la app está funcionando"""
    return jsonify({
        'status': 'healthy',
        'timestamp': datetime.datetime.now().isoformat(),
        'directorios': {
            'casos': CASE_BASE_DIR,
            'uploads': UPLOAD_FOLDER,
            'reportes': REPORT_FOLDER
        }
    })

if __name__ == '__main__':
    logging.info("🚀 Iniciando Sistema de Análisis Forense")
    logging.info(f"📁 Directorio de casos: {CASE_BASE_DIR}")
    logging.info(f"📁 Directorio de uploads: {UPLOAD_FOLDER}")
    logging.info(f"🌐 Servidor disponible en: http://127.0.0.1:8080")
    app.run(debug=True, host='0.0.0.0', port=8080)