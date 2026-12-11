# Firewall de cuarta generación con inteligencia artificial

Prototipo académico de seguridad informática que combina filtrado estático de paquetes, seguimiento del tráfico y aprendizaje automático para identificar comunicaciones potencialmente maliciosas en un laboratorio Linux.

## Objetivos

- Integrar un modelo Random Forest con el subsistema Netfilter de Linux.
- Clasificar tráfico normal y potencialmente malicioso mediante estadísticas de red.
- Aplicar reglas de filtrado y decisiones de aceptación o descarte.
- Validar el comportamiento mediante datos históricos y pruebas en máquinas virtuales.

## Arquitectura

El prototipo combina cuatro capas:

1. **Reglas estáticas:** restricciones por IP y puertos (23, 445 y 3389).
2. **Seguimiento del tráfico:** estadísticas bidireccionales por flujo en v1 y por IP remota en v2.
3. **Extracción de características:** duración, cantidad de paquetes, bytes y tasas de transmisión.
4. **Motor de IA:** clasificación binaria mediante Random Forest y decisión ACCEPT o DROP.

El término cuarta generación describe estas cuatro capas del prototipo; no constituye una certificación de seguridad.

## Estructura del proyecto

| Archivo o carpeta | Descripción |
| --- | --- |
| `unir.py` | Consolida los CSV del conjunto CIC-IDS2017. |
| `firewall_ia.py` | Entrenamiento del modelo y ejecución de la primera versión. |
| `firewall_ia_v2.py` | Segunda versión del motor de filtrado en vivo. |
| `model.joblib` | Modelo serializado generado durante el entrenamiento. |
| `demo_modelo.py` | Script utilizado en la demostración histórica documentada, si se encuentra disponible. |
| `firewall.log` | Registro generado durante la ejecución. |
| `MachineLearningCVE/` | Carpeta local de archivos CSV originales (no incluida). |
| `dataset.csv` | Conjunto de datos consolidado (no incluido). |

## Dataset

Se utilizó CIC-IDS2017, desarrollado por el Canadian Institute for Cybersecurity de la Universidad de New Brunswick. El conjunto incluye tráfico benigno y escenarios de ataques como DDoS, DoS, PortScan, fuerza bruta, bots y ataques web.

**Importante:** los ocho CSV originales y el archivo consolidado `dataset.csv` no se incluyen en el repositorio por limitaciones de espacio de almacenamiento. El archivo consolidado ocupaba aproximadamente 944 MB según el explorador de archivos. Para reproducir el entrenamiento, es necesario obtener los datos de CIC-IDS2017 por separado.

Fuente del dataset: [CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html).

## Requisitos

- Python 3.
- pandas, NumPy, scikit-learn y joblib.
- Para el filtrado en vivo: Linux, NetfilterQueue, iptables y Scapy (v1).
- Permisos administrativos para configurar Netfilter.
- Una red de laboratorio aislada o máquinas virtuales, por ejemplo, Oracle VirtualBox.

### Preparación del entorno

En Linux, desde la carpeta del proyecto:

```bash
python3 -m venv venv
source venv/bin/activate
python -m pip install pandas numpy scikit-learn joblib
```

Para el componente de filtrado en vivo, se requieren además las bibliotecas de desarrollo de Netfilter Queue y los paquetes Python correspondientes. Las versiones exactas utilizadas durante el desarrollo no se conservaron en un archivo de dependencias; conviene comprobar la compatibilidad antes de cargar el modelo.

## Preparación de datos y entrenamiento

1. Obtener los ocho CSV originales de CIC-IDS2017.
2. Colocarlos en la carpeta local `MachineLearningCVE/`.
3. Desde la raíz del proyecto ejecutar:

```bash
python unir.py
python firewall_ia.py train dataset.csv
```

El primer comando genera el archivo consolidado. El segundo limpia valores ausentes e infinitos, convierte las etiquetas en clases binarias (0 = normal, 1 = ataque), divide las observaciones de forma estratificada y entrena un Random Forest de 100 árboles.

El modelo se guarda en `model.joblib`. Si se dispone de un modelo compatible y confiable, no es necesario volver a entrenarlo para utilizar el prototipo. El archivo pesa aproximadamente 110,5 MB; si se distribuye en GitHub, puede requerir Git LFS u otro mecanismo de almacenamiento de archivos grandes.

### Características utilizadas

| Variable | Descripción |
| --- | --- |
| Destination Port | Puerto de destino |
| Flow Duration | Duración en microsegundos |
| Total Fwd Packets | Paquetes en sentido directo |
| Total Backward Packets | Paquetes en sentido inverso |
| Total Length of Fwd Packets | Bytes en sentido directo |
| Total Length of Bwd Packets | Bytes en sentido inverso |
| Flow Bytes/s | Bytes por segundo |
| Flow Packets/s | Paquetes por segundo |
| Packet Length Mean | Longitud media del paquete |

## Ejecución en el laboratorio

El componente de filtrado en vivo se ejecuta en Linux y requiere que las reglas Netfilter previamente configuradas para la red de prueba entreguen los paquetes a NFQUEUE número 0. En el laboratorio documentado se utilizaron las cadenas INPUT y OUTPUT para observar el tráfico dirigido al equipo firewall y sus respuestas.

- Primera versión: el script `firewall_ia.py` dispone del modo `run`.
- Segunda versión: `firewall_ia_v2.py` dispone únicamente del modo de ejecución en vivo y reutiliza `model.joblib`.

Ambas versiones escriben eventos en `firewall.log`. La segunda admite las variables de entorno opcionales `FW_IP` (por defecto 192.168.56.10) y `THRESHOLD` (por defecto 0,70).

Las pruebas se deben realizar exclusivamente en una red aislada propia o autorizada. No se recomienda desplegar el prototipo directamente sobre redes de producción.

## Comparación de versiones

| Característica | v1 | v2 |
| --- | --- | --- |
| Agrupación | Flujo por quíntupla | IP remota |
| Evaluación | Cada 10 paquetes | Al acumular 10 paquetes |
| Umbral de ataque | 0,80 | 0,70 configurable |
| Bloqueo por IA | Sin expiración durante la ejecución | 60 segundos |
| Estadísticas de bytes | Longitud del paquete IP | Carga útil aproximada |
| Filtrado de puertos | TCP/UDP | TCP SYN sin ACK y UDP entrante |
| Registro | Descartes y bloqueos | Evaluaciones, bloqueos y desbloqueos |

## Resultados experimentales

La división fue de 70 % para entrenamiento y 30 % para prueba. El reporte histórico contiene 848.363 flujos de prueba.

| Clase | Precisión | Recall | F1-score | Soporte |
| --- | ---: | ---: | ---: | ---: |
| Normal | 1,00 | 1,00 | 1,00 | 681.396 |
| Ataque | 0,98 | 0,99 | 0,99 | 166.967 |

La exactitud global mostrada fue 1,00 redondeada a dos decimales, lo que no significa que el modelo no cometiera errores.

En una demostración histórica sobre 50.000 flujos:

| Tráfico | Porcentaje bloqueado |
| --- | ---: |
| BENIGN | 0,3 % |
| DoS Hulk | 99,2 % |
| PortScan | 99,3 % |
| DDoS | 100,0 % |
| DoS GoldenEye | 95,2 % |
| Bot | 63,2 % |
| Ataques web de fuerza bruta | 20,0 % |
| XSS | 0,0 % |

Las pruebas virtuales comprobaron conectividad HTTP legítima y filtrado de los puertos 23, 445 y 3389. Los registros de eventos respaldan los descartes por las reglas estáticas.

**Alcance de la evidencia:** el rendimiento del modelo se documentó fuera de línea; el bloqueo por IA en tráfico real y la expiración del bloqueo de v2 requieren validación experimental adicional.

## Limitaciones y trabajo futuro

- Evaluar el modelo con tráfico independiente y en tiempo real.
- Reducir diferencias entre las características del dataset y las calculadas en vivo.
- Medir latencia, falsos positivos y rendimiento del procesamiento.
- Mejorar la detección de ataques web y clases minoritarias.
- Revisar la expiración de ventanas, el manejo de errores y la política de bloqueo por IP.
- Documentar versiones exactas de dependencias y automatizar pruebas reproducibles.

## Documentación

El informe técnico del proyecto recoge la metodología, el funcionamiento, los resultados y las capturas originales de las pruebas.

## Uso académico

Este proyecto se desarrolló con fines educativos y de investigación en seguridad informática. Es un prototipo experimental y no sustituye un firewall de producción.
