// =============================================================================
// SecureDev - Pipeline DevSecOps (Jenkins nativo en Kali Linux, SIN Docker)
// Etapas con los nombres de las guias del curso (3.1.2 - 3.4.2):
//   Build -> Test -> Analyze -> Dependency Management -> Security Test
//   -> Generate Documentation -> Version Control -> Deploy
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
        PIPENV_VENV_IN_PROJECT   = '1'                    // venv en ./.venv del workspace
        PIPENV_IGNORE_VIRTUALENVS = '1'
        PIPENV_NOSPIN            = '1'
        PIPENV_YES               = '1'
        VENV         = "${WORKSPACE}/.venv"
        REPORTS      = "${WORKSPACE}/reports"
        STAGING_PORT = '5001'
        PROD_DIR     = '/opt/securedev'
        PROD_URL     = 'http://127.0.0.1:5000'
        GIT_CRED     = 'github-token'                     // credencial Jenkins (usuario + token GitHub)
    }

    stages {

        // ------------------------------------------------------------- BUILD
        stage('Build') {
            steps {
                checkout scm
                sh '''
                    rm -rf "$REPORTS" build && mkdir -p "$REPORTS" build
                    # Instala EXACTAMENTE lo del Pipfile.lock (falla si el lock no coincide)
                    pipenv install --dev --deploy
                    pipenv run python -m py_compile app/app.py

                    # Registro de trazabilidad del build
                    {
                      echo "Build:      ${JOB_NAME} #${BUILD_NUMBER}"
                      echo "Fecha:      $(date -Iseconds)"
                      echo "Commit:     $(git rev-parse HEAD)"
                      echo "Autor:      $(git log -1 --pretty='%an')"
                      echo "Mensaje:    $(git log -1 --pretty='%s')"
                      echo "Python:     $(pipenv run python --version)"
                      echo "pipenv:     $(pipenv --version)"
                      echo "--- Dependencias instaladas (pip freeze) ---"
                      pipenv run pip freeze
                    } > "$REPORTS/build-info.txt"
                '''
            }
        }

        // -------------------------------------------------------------- TEST
        stage('Test') {
            steps {
                catchError(buildResult: 'UNSTABLE', stageResult: 'FAILURE') {
                    sh 'pipenv run pytest -v --junitxml="$REPORTS/pytest.xml" tests/'
                }
            }
        }

        // ----------------------------------------------------------- ANALYZE
        // SAST (equivalente a SonarQube de la guia 3.2.2): Bandit + Semgrep
        stage('Analyze') {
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

        // --------------------------------------------- DEPENDENCY MANAGEMENT
        // Guia 3.3.2: pipenv + informes de estado y seguridad de dependencias.
        // SCA con pip-audit (equivalente a OWASP Dependency-Check de la guia 3.2.2).
        stage('Dependency Management') {
            steps {
                sh '''
                    pipenv verify                       | tee "$REPORTS/pipenv-verify.txt"
                    pipenv graph                        > "$REPORTS/dependency-graph.txt"
                    pipenv update --outdated            > "$REPORTS/dependencies-outdated.txt" 2>&1 || true
                    pipenv requirements --hash          > "$REPORTS/requirements-lock.txt"
                '''
                script {
                    def rc = sh(returnStatus: true, script: '''
                        "$TOOLS/pip-audit" -r "$REPORTS/requirements-lock.txt" --require-hashes --disable-pip \
                            -f json -o "$REPORTS/pip-audit.json"
                        rc=$?
                        "$TOOLS/pip-audit" -r "$REPORTS/requirements-lock.txt" --require-hashes --disable-pip \
                            -f markdown > "$REPORTS/pip-audit.md" || true
                        cat "$REPORTS/pip-audit.md"
                        exit $rc
                    ''')
                    if (rc != 0) { unstable('Dependency Management: pip-audit encontro dependencias vulnerables') }
                }
            }
        }

        // ----------------------------------------------------- SECURITY TEST
        // DAST con OWASP ZAP sobre un entorno de prueba (staging) temporal
        stage('Security Test') {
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
                    if (high != '0') { unstable("Security Test: ZAP encontro ${high} alerta(s) High") }
                }
            }
            post {
                always {
                    sh 'kill $(cat "$WORKSPACE/staging.pid") 2>/dev/null || true'
                }
            }
        }

        // -------------------------------------------- GENERATE DOCUMENTATION
        // Guia 3.4.2: Doxygen genera la documentacion desde los comentarios del codigo.
        // Si hay codigo sin documentar, la ETAPA queda UNSTABLE (alerta), sin bloquear el deploy.
        stage('Generate Documentation') {
            steps {
                sh '''
                    doxygen Doxyfile
                    cp build/doxygen-warnings.log "$REPORTS/doxygen-warnings.log"
                    echo "Advertencias de documentacion: $(grep -c . build/doxygen-warnings.log || true)"
                '''
                catchError(buildResult: 'SUCCESS', stageResult: 'UNSTABLE') {
                    sh '''
                        if [ -s build/doxygen-warnings.log ]; then
                            cat build/doxygen-warnings.log
                            echo "ALERTA: hay elementos sin documentar o con errores de documentacion"
                            exit 1
                        fi
                    '''
                }
            }
        }

        // --------------------------------------------------- VERSION CONTROL
        // Guia 3.4.2: actualiza el repositorio Git con la documentacion generada.
        // Se publica en la rama "docs" (NO en main) para no disparar Poll SCM en bucle.
        stage('Version Control') {
            steps {
                catchError(buildResult: 'UNSTABLE', stageResult: 'FAILURE') {
                    withCredentials([usernamePassword(credentialsId: env.GIT_CRED,
                                     usernameVariable: 'GH_USER', passwordVariable: 'GH_TOKEN')]) {
                        sh '''
                            SRC=$(git rev-parse --short HEAD)
                            REPO_URL=$(git config --get remote.origin.url)
                            # El token se entrega por un "credential helper" (no queda en URLs ni en logs)
                            GITAUTH='!f() { echo "username=$GH_USER"; echo "password=$GH_TOKEN"; }; f'

                            rm -rf build/docs-branch
                            if git -c credential.helper="$GITAUTH" ls-remote --exit-code --heads "$REPO_URL" docs >/dev/null 2>&1; then
                                git -c credential.helper="$GITAUTH" clone -q --branch docs --single-branch "$REPO_URL" build/docs-branch
                            else
                                git init -q -b docs build/docs-branch
                            fi

                            cd build/docs-branch
                            find . -mindepth 1 -maxdepth 1 ! -name .git -exec rm -rf {} +
                            cp -r ../doxygen/html/. .
                            touch .nojekyll
                            {
                              echo "Documentacion generada por Jenkins"
                              echo "Build:  ${JOB_NAME} #${BUILD_NUMBER}"
                              echo "Commit: ${SRC}"
                              echo "Fecha:  $(date -Iseconds)"
                            } > BUILD_INFO.txt
                            git add -A
                            git -c user.name="Jenkins CI" -c user.email="jenkins@securedev.local" \
                                commit -q -m "docs: Doxygen build #${BUILD_NUMBER} (commit ${SRC})" || echo "Sin cambios en la documentacion"
                            git -c credential.helper="$GITAUTH" push -q "$REPO_URL" docs
                            echo "Documentacion publicada en la rama 'docs' (build #${BUILD_NUMBER}, commit ${SRC})" \
                                | tee -a "$REPORTS/build-info.txt"
                        '''
                    }
                }
            }
        }

        // ------------------------------------------------------------ DEPLOY
        stage('Deploy') {
            when {
                expression { currentBuild.currentResult == 'SUCCESS' }   // puerta de seguridad
            }
            steps {
                sh '''
                    rm -rf "$PROD_DIR/app" && cp -r app "$PROD_DIR/app"
                    pipenv requirements --hash > "$PROD_DIR/requirements.txt"
                    [ -x "$PROD_DIR/venv/bin/pip" ] || python3 -m venv "$PROD_DIR/venv"
                    "$PROD_DIR/venv/bin/pip" install -q --require-hashes -r "$PROD_DIR/requirements.txt"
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
            publishHTML(target: [reportName: 'Documentacion (Doxygen)', reportDir: 'build/doxygen/html',
                reportFiles: 'index.html', keepAll: true, alwaysLinkToLastBuild: true,
                allowMissing: true])
        }
        success  { echo 'Pipeline OK: sin hallazgos de seguridad, desplegado a produccion.' }
        unstable { echo 'Pipeline UNSTABLE: hallazgos de seguridad -> NO se desplego a produccion.' }
        failure  { echo 'Pipeline FALLIDO: revisar consola.' }
    }
}
