# app.py
from flask import Flask, render_template, request, jsonify, Response
from pymongo import MongoClient
import requests
import config
from datetime import datetime, timedelta
from bson import json_util, ObjectId
import json
import csv
import io

app = Flask(__name__)

# --- Database Connection ---
MONGO_URI = "mongodb://localhost:27017/"  # Local MongoDB connection
client = MongoClient(MONGO_URI)
db = client.cti_dashboard
threat_collection = db.threats

# --- API Configurations ---
VT_API_KEY = config.VIRUSTOTAL_API_KEY
ABUSEIPDB_API_KEY = config.ABUSEIPDB_API_KEY
VT_API_URL = "https://www.virustotal.com/api/v3/"
ABUSEIPDB_API_URL = "https://api.abuseipdb.com/api/v2/check"

# --- ROUTES ---

@app.route('/')
def index():
    """Main dashboard — show latest 20 lookups"""
    recent_lookups = list(threat_collection.find().sort('lookup_time', -1).limit(20))
    return render_template('index.html', lookups=recent_lookups)


@app.route('/api/tag/<item_id>', methods=['POST'])
def add_tag(item_id):
    """Adds a tag to a specific threat record."""
    tag = request.form.get('tag')
    if not tag:
        return jsonify({'status': 'error', 'message': 'Tag cannot be empty'}), 400

    try:
        result = threat_collection.update_one(
            {'_id': ObjectId(item_id)},
            {'$addToSet': {'tags': tag.strip()}}
        )

        if result.matched_count == 0:
            return jsonify({'status': 'error', 'message': 'Item not found'}), 404
        
        return jsonify({'status': 'success', 'message': 'Tag added'})

    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)}), 500


@app.route('/export/csv')
def export_csv():
    """Exports all threat intelligence data to a CSV file."""
    output = io.StringIO()
    writer = csv.writer(output)

    headers = [
        'Indicator', 'Type', 'Lookup Time', 'VT Malicious', 'VT Suspicious',
        'VT Reputation', 'AbuseIPDB Score', 'AbuseIPDB Reports', 'Tags'
    ]
    writer.writerow(headers)

    for item in threat_collection.find():
        vt_data = item.get('parsed_data', {}).get('virustotal', {})
        abuse_data = item.get('parsed_data', {}).get('abuseipdb', {})
        tags = ', '.join(item.get('tags', []))

        row = [
            item.get('indicator', ''),
            item.get('type', ''),
            item.get('lookup_time', '').isoformat() if item.get('lookup_time') else '',
            vt_data.get('malicious', ''),
            vt_data.get('suspicious', ''),
            vt_data.get('reputation', ''),
            abuse_data.get('score', ''),
            abuse_data.get('total_reports', ''),
            tags
        ]
        writer.writerow(row)

    output.seek(0)
    return Response(
        output,
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment;filename=threat_intelligence_export.csv"}
    )


@app.route('/lookup', methods=['POST'])
def lookup():
    indicator = request.form.get('indicator')
    if not indicator:
        return jsonify({'error': 'No indicator provided'}), 400

    if '.' in indicator and all(c.isdigit() or c == '.' for c in indicator):
        indicator_type = 'ip'
    else:
        indicator_type = 'domain'

    vt_data = get_virustotal_data(indicator, indicator_type)
    abuseipdb_data = get_abuseipdb_data(indicator) if indicator_type == 'ip' else None

    parsed_data = parse_api_data(vt_data, abuseipdb_data, indicator_type)

    threat_collection.insert_one({
        'indicator': indicator,
        'type': indicator_type,
        'lookup_time': datetime.utcnow(),
        'virustotal_raw': vt_data,
        'abuseipdb_raw': abuseipdb_data,
        'parsed_data': parsed_data
    })

    return jsonify(parsed_data)


@app.route('/api/trends')
def trends():
    """Provides aggregated data for dashboard visualizations."""
    pipeline_daily_lookups = [
        {'$match': {'lookup_time': {'$gte': datetime.utcnow() - timedelta(days=7)}}},
        {'$group': {
            '_id': {'$dateToString': {'format': '%Y-%m-%d', 'date': '$lookup_time'}},
            'count': {'$sum': 1}
        }},
        {'$sort': {'_id': 1}}
    ]
    daily_lookups = list(threat_collection.aggregate(pipeline_daily_lookups))

    pipeline_threat_breakdown = [
        {'$group': {
            '_id': None,
            'total_malicious': {'$sum': '$parsed_data.virustotal.malicious'},
            'total_suspicious': {'$sum': '$parsed_data.virustotal.suspicious'}
        }}
    ]
    threat_breakdown = list(threat_collection.aggregate(pipeline_threat_breakdown))

    breakdown_data = {'malicious': 0, 'suspicious': 0}
    if threat_breakdown:
        breakdown_data['malicious'] = threat_breakdown[0].get('total_malicious', 0)
        breakdown_data['suspicious'] = threat_breakdown[0].get('total_suspicious', 0)

    return json.dumps({
        'daily_lookups': daily_lookups,
        'threat_breakdown': breakdown_data
    }, default=json_util.default)


# --- Helper Functions ---

def parse_api_data(vt_data, abuseipdb_data, indicator_type):
    parsed = {'virustotal': {}, 'abuseipdb': {}}

    if vt_data and not vt_data.get('error'):
        stats = vt_data.get('data', {}).get('attributes', {}).get('last_analysis_stats', {})
        parsed['virustotal']['malicious'] = stats.get('malicious', 0)
        parsed['virustotal']['suspicious'] = stats.get('suspicious', 0)
        parsed['virustotal']['harmless'] = stats.get('harmless', 0)
        parsed['virustotal']['undetected'] = stats.get('undetected', 0)
        parsed['virustotal']['reputation'] = vt_data.get('data', {}).get('attributes', {}).get('reputation', 'N/A')

    if abuseipdb_data and not abuseipdb_data.get('error') and indicator_type == 'ip':
        data = abuseipdb_data.get('data', {})
        parsed['abuseipdb']['score'] = data.get('abuseConfidenceScore', 0)
        parsed['abuseipdb']['country'] = data.get('countryCode', 'N/A')
        parsed['abuseipdb']['isp'] = data.get('isp', 'N/A')
        parsed['abuseipdb']['total_reports'] = data.get('totalReports', 0)

    return parsed


def get_virustotal_data(indicator, indicator_type):
    headers = {'x-apikey': VT_API_KEY}
    endpoint = f"ip_addresses/{indicator}" if indicator_type == 'ip' else f"domains/{indicator}"
    try:
        response = requests.get(VT_API_URL + endpoint, headers=headers)
        response.raise_for_status()
        return response.json()
    except requests.exceptions.RequestException as e:
        if e.response and e.response.status_code == 404:
            return {'error': 'Indicator not found in VirusTotal.'}
        return {'error': str(e)}


def get_abuseipdb_data(ip):
    headers = {'Key': ABUSEIPDB_API_KEY, 'Accept': 'application/json'}
    params = {'ipAddress': ip, 'maxAgeInDays': '90'}
    try:
        response = requests.get(ABUSEIPDB_API_URL, headers=headers, params=params)
        response.raise_for_status()
        return response.json()
    except requests.exceptions.RequestException as e:
        if e.response and e.response.status_code == 404:
            return {'error': 'Indicator not found in AbuseIPDB.'}
        return {'error': str(e)}


# --- MAIN ---
if __name__ == '__main__':
    app.run(debug=True)
