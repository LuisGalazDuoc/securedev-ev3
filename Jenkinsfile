// =============================================================================
// SecureDev - Pipeline DevSecOps (Jenkins nativo en Kali Linux, SIN Docker)
// Etapas: BUILD -> TEST (unitarias + SAST + SCA + DAST/ZAP) -> DEPLOY (produccion)
// Puerta de seguridad: si alguna prueba de seguridad encuentra problemas, el build
// queda UNSTABLE y NO se despliega a produccion.
// =============================================================================
pipeline {
    agent any

    options {
        timestamps()
        buildDiscarder(logRotator(numToKeepStr: '30'))   // conserva historial (trazabilidad)
        disableConcurrentBuilds()
    }

    triggers {
        pollSCM('H/5 * * * *')   // revisa GitHub cada 5 min (la VM esta detras de NAT)
    }

    environment {
        TOOLS        = '/opt/devsecops-tools/venv/bin'   // bandit, semgrep, pip-audit
        ZAP          = '/usr/share/zaproxy/zap.sh'
        VENV         = "${WORKSPACE}/venv"
        REPORTS      = "${WORKSPACE}/reports"
        STAGING_PORT = '5001'
        PROD_DIR     = '/opt/securedev'
        PROD_URL     = 'http://127.0.0.1:5000'
    }

    stages {

        // ------------------------------------------------------------- BUILD
        stage('Build') {
            steps {
                checkout scm
                sh '''
                    rm -rf "$REPORTS" && mkdir -p "$REPORTS"
                    python3 -m venv "$VENV"
                    "$VENV/bin/pip" install -q --upgrade pip
                    "$VENV/bin/pip" install -q -r requirements.txt -r requirements-dev.txt
                    "$VENV/bin/python" -m py_compile app/app.py

                    # Registro de trazabilidad del build
                    {
                      echo "Build:      ${JOB_NAME} #${BUILD_NUMBER}"
                      echo "Fecha:      $(date -Iseconds)"
                      echo "Commit:     $(git rev-parse HEAD)"
                      echo "Autor:      $(git log -1 --pretty='%an')"
                      echo "Mensaje:    $(git log -1 --pretty='%s')"
                      echo "Python:     $($VENV/bin/python --version)"
                      echo "--- Dependencias instaladas ---"
                      "$VENV/bin/pip" freeze
                    } > "$REPORTS/build-info.txt"
                '''
            }
        }

        // -------------------------------------------------------------- TEST
        stage('Test: Pruebas unitarias') {
            steps {
                catchError(buildResult: 'UNSTABLE', stageResult: 'FAILURE') {
                    sh '"$VENV/bin/python" -m pytest -v --junitxml="$REPORTS/pytest.xml" tests/'
                }
            }
        }

        stage('Test: SAST (Bandit + Semgrep)') {
            steps {
                sh '''
                    "$TOOLS/bandit" -r app -f html -o "$REPORTS/bandit.html" --exit-zero
                    "$TOOLS/bandit" -r app -f json -o "$REPORTS/bandit.json" --exit-zero
                    "$TOOLS/semgrep" scan --metrics=off --config semgrep/ \
                        --json -o "$REPORTS/semgrep.json" app/ || true
                    "$TOOLS/semgrep" scan --metrics=off --config semgrep/ app/ \
                        | tee "$REPORTS/semgrep.txt" || true
                '''
                script {
                    def n = sh(returnStdout: true, script:
                        '''python3 -c "import json;print(len(json.load(open('$REPORTS/semgrep.json'))['results']))"''').trim()
                    echo "Semgrep: ${n} hallazgo(s)"
                    if (n != '0') { unstable("SAST: Semgrep encontro ${n} hallazgo(s)") }
                    def b = sh(returnStdout: true, script:
                        '''python3 -c "import json;print(sum(1 for r in json.load(open('$REPORTS/bandit.json'))['results'] if r['issue_severity'] in ('MEDIUM','HIGH')))"''').trim()
                    echo "Bandit: ${b} hallazgo(s) Medium/High"
                    if (b != '0') { unstable("SAST: Bandit encontro ${b} hallazgo(s) Medium/High") }
                }
            }
        }

        stage('Test: SCA (pip-audit)') {
            steps {
                script {
                    def rc = sh(returnStatus: true, script: '''
                        "$TOOLS/pip-audit" -r requirements.txt -f json -o "$REPORTS/pip-audit.json"
                        rc=$?
                        "$TOOLS/pip-audit" -r requirements.txt -f markdown > "$REPORTS/pip-audit.md" || true
                        exit $rc
                    ''')
                    if (rc != 0) { unstable('SCA: pip-audit encontro dependencias vulnerables') }
                }
            }
        }

        stage('Test: DAST (OWASP ZAP en staging)') {
            steps {
                sh '''
                    # 1) Levantar staging temporal en :5001
                    cd app
                    nohup "$VENV/bin/gunicorn" -b 127.0.0.1:$STAGING_PORT -w 1 app:app \
                        > "$REPORTS/staging.log" 2>&1 &
                    echo $! > "$WORKSPACE/staging.pid"
                    cd ..
                    for i in $(seq 1 30); do
                        curl -fs "http://127.0.0.1:$STAGING_PORT/?input=ping" >/dev/null && break
                        sleep 1
                    done

                    # 2) Preparar el plan de automatizacion de ZAP
                    sed -e "s#__TARGET__#http://127.0.0.1:$STAGING_PORT#g" \
                        -e "s#__REPORT_DIR__#$REPORTS#g" \
                        zap/zap-automation.yaml > "$REPORTS/zap-plan.yaml"

                    # 3) Ejecutar ZAP en modo comando (sin interfaz grafica)
                    "$ZAP" -cmd -dir "$WORKSPACE/.zap-home" -port 8095 \
                        -autorun "$REPORTS/zap-plan.yaml" || true
                '''
                script {
                    def high = sh(returnStdout: true, script: '''python3 - <<'EOF'
import json, os
d = json.load(open(os.environ["REPORTS"] + "/zap-report.json"))
alerts = [a for s in d.get("site", []) for a in s.get("alerts", [])]
for a in alerts:
    print("ZAP", a["riskdesc"], "-", a["name"], file=__import__("sys").stderr)
print(sum(1 for a in alerts if a.get("riskcode") == "3"))
EOF''').trim()
                    echo "ZAP: ${high} alerta(s) de riesgo ALTO"
                    if (high != '0') { unstable("DAST: ZAP encontro ${high} alerta(s) High") }
                }
            }
            post {
                always {
                    sh 'kill $(cat "$WORKSPACE/staging.pid") 2>/dev/null || true'
                }
            }
        }

        // ------------------------------------------------------------ DEPLOY
        stage('Deploy: Produccion') {
            when {
                expression { currentBuild.currentResult == 'SUCCESS' }   // puerta de seguridad
            }
            steps {
                sh '''
                    rm -rf "$PROD_DIR/app" && cp -r app "$PROD_DIR/app"
                    cp requirements.txt "$PROD_DIR/requirements.txt"
                    [ -x "$PROD_DIR/venv/bin/pip" ] || python3 -m venv "$PROD_DIR/venv"
                    "$PROD_DIR/venv/bin/pip" install -q -r "$PROD_DIR/requirements.txt"
                    git rev-parse HEAD > "$PROD_DIR/DEPLOYED_COMMIT"
                    sudo /usr/bin/systemctl restart securedev
                    sleep 3
                    curl -fsS "$PROD_URL/?input=smoke-test" | tee "$REPORTS/smoke-test.txt"
                    curl -fsS -o /dev/null "$PROD_URL/metrics"
                    echo "Desplegado en produccion: build ${BUILD_NUMBER}, commit $(git rev-parse --short HEAD)" \
                        | tee -a "$REPORTS/build-info.txt"
                '''
            }
        }
    }

    post {
        always {
            junit allowEmptyResults: true, testResults: 'reports/pytest.xml'
            archiveArtifacts artifacts: 'reports/**', allowEmptyArchive: true, fingerprint: true
            publishHTML(target: [reportName: 'OWASP ZAP', reportDir: 'reports',
                reportFiles: 'zap-report.html', keepAll: true, alwaysLinkToLastBuild: true,
                allowMissing: true])
            publishHTML(target: [reportName: 'Bandit SAST', reportDir: 'reports',
                reportFiles: 'bandit.html', keepAll: true, alwaysLinkToLastBuild: true,
                allowMissing: true])
        }
        success  { echo 'Pipeline OK: sin hallazgos de seguridad, desplegado a produccion.' }
        unstable { echo 'Pipeline UNSTABLE: hallazgos de seguridad -> NO se desplego a produccion.' }
        failure  { echo 'Pipeline FALLIDO: revisar consola.' }
    }
}
