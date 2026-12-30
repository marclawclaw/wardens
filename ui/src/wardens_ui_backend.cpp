#include "wardens_ui_backend.h"

#include "logos_sdk.h"

#include <QJsonDocument>
#include <QJsonObject>

namespace {
constexpr int kPollMs = 5000;
constexpr int kJobsMs = 1000;
constexpr int kJobsShown = 20;
constexpr int kRequestsShown = 50;
/// Rounds of looking that fail before the view hears of it: one can fail as the app starts, or as LEZ is slow once.
constexpr int kRoundsToShow = 2;

QString text(const QJsonValue& value) {
    if (value.isArray()) return QString::fromUtf8(QJsonDocument(value.toArray()).toJson(QJsonDocument::Compact));
    if (value.isObject()) return QString::fromUtf8(QJsonDocument(value.toObject()).toJson(QJsonDocument::Compact));
    return {};
}

/// The failure of a call, in words for the view.
QString failure(const std::string& message) {
    const QString said = QString::fromStdString(message);
    if (said.contains(QLatin1String("timed out")))
        return QStringLiteral("wardens_module did not answer in time. It may be waiting for LEZ.");
    return said;
}
}  // namespace

struct WardensUiBackend::Round {
    int pending = 0;
    QString error;
};

template <typename Answer>
auto WardensUiBackend::answered(Then then) {
    return [this, then = std::move(then)](logos::AsyncResult<Answer> answer) {
        setAvailable(answer.ok());
        if (!answer.ok()) {
            setLastError(failure(answer.error.message));
            return;
        }
        const QJsonObject said = QJsonDocument::fromJson(answer.value.toUtf8()).object();
        if (said.value("ok").toBool()) then(said.value("result"));
        else setLastError(said.value("error").toString(QStringLiteral("wardens_module gave no answer")));
    };
}

template <typename Answer>
auto WardensUiBackend::polled(std::shared_ptr<Round> round, Then then) {
    ++round->pending;
    return [this, round, then = std::move(then)](logos::AsyncResult<Answer> answer) {
        setAvailable(answer.ok());
        QString error;
        if (!answer.ok()) {
            error = failure(answer.error.message);
        } else {
            const QJsonObject said = QJsonDocument::fromJson(answer.value.toUtf8()).object();
            if (said.value("ok").toBool()) then(said.value("result"));
            else error = said.value("error").toString(QStringLiteral("wardens_module gave no answer"));
        }
        if (round->error.isEmpty()) round->error = error;
        if (--round->pending == 0) ended(*round);
    };
}

void WardensUiBackend::ended(const Round& round) {
    if (round.error.isEmpty()) {
        m_failedRounds = 0;
        setPollError({});
    } else if (++m_failedRounds >= kRoundsToShow) {
        setPollError(round.error);
    }
}

auto WardensUiBackend::started(const QString& what, const QString& subject) {
    setLastError({});
    return answered<QString>([this, what, subject](const QJsonValue& result) {
        const QJsonObject job{{"number", result["job"]}, {"what", what}, {"subject", subject}, {"state", "waiting"}};
        m_begun.prepend(job);
        while (m_begun.size() > kJobsShown) m_begun.removeLast();
        setJobsJson(text(m_begun));
        m_jobs->start();
    });
}

void WardensUiBackend::onContextReady() {
    m_poll = new QTimer(this);
    m_poll->setInterval(kPollMs);
    connect(m_poll, &QTimer::timeout, this, [this] { refresh(); });
    m_poll->start();
    m_jobs = new QTimer(this);
    m_jobs->setInterval(kJobsMs);
    connect(m_jobs, &QTimer::timeout, this, [this] { followJobs(); });
    refresh();
}

void WardensUiBackend::refresh() {
    if (!isContextReady()) return;
    auto round = std::make_shared<Round>();
    modules().wardens_module.get_configAsyncResult(polled<QString>(round, [this, round](const QJsonValue& config) {
        setConfigJson(text(config));
        // Until it is configured, there is no program to ask about.
        if (!config.isObject()) return;
        auto& module = modules().wardens_module;
        module.statusAsyncResult(polled<QString>(round, [this](const QJsonValue& status) { setStatusJson(text(status)); }));
        module.programAsyncResult(polled<QString>(round, [this](const QJsonValue& program) { setProgramJson(text(program)); }));
        module.wardenAsyncResult(QString(), polled<QString>(round, [this](const QJsonValue& warden) {
            // "null" is an account that is no warden, and empty is not known yet.
            setWardenJson(warden.isObject() ? text(warden) : QStringLiteral("null"));
        }));
        module.requestsAsyncResult(0, kRequestsShown, polled<QString>(round, [this](const QJsonValue& found) { setRequestsJson(text(found)); }));
        if (!secretId().isEmpty()) lookAtSecret(secretId(), round);
    }));
}

void WardensUiBackend::openSecret(QString id) {
    if (!isContextReady()) return;
    if (id != secretId()) {
        setSecretId(id);
        setSecretJson({});
        setEventJson({});
    }
    if (!id.isEmpty()) lookAtSecret(id, std::make_shared<Round>());
}

void WardensUiBackend::lookAtSecret(const QString& id, std::shared_ptr<Round> round) {
    modules().wardens_module.secretAsyncResult(id, polled<QString>(round, [this, id, round](const QJsonValue& secret) {
        if (id != secretId()) return;
        setSecretJson(text(secret));
        const QJsonValue last = secret["lastEvent"];
        if (last.isDouble()) {
            modules().wardens_module.eventAsyncResult(qulonglong(last.toInteger()), polled<QString>(round, [this, id, last](const QJsonValue& event) {
                if (id != secretId()) return;
                QJsonObject shown = event.toObject();
                shown.insert("number", last);
                setEventJson(text(shown));
            }));
        }
    }));
}

void WardensUiBackend::followJobs() {
    bool waiting = false;
    auto round = std::make_shared<Round>();
    for (const QJsonValue& begun : std::as_const(m_begun)) {
        if (begun["state"].toString() != QLatin1String("waiting")) continue;
        waiting = true;
        const int number = begun["number"].toInt();
        modules().wardens_module.jobAsyncResult(qulonglong(number), polled<QString>(round, [this, number](const QJsonValue& job) {
            if (job["state"].toString() != QLatin1String("waiting")) setJob(number, job.toObject());
        }));
    }
    if (!waiting) m_jobs->stop();
}

void WardensUiBackend::setJob(int number, const QJsonObject& job) {
    for (qsizetype i = 0; i < m_begun.size(); ++i) {
        QJsonObject begun = m_begun[i].toObject();
        if (begun.value("number").toInt() != number) continue;
        for (const char* key : {"state", "result", "error"}) begun.insert(QLatin1String(key), job.value(QLatin1String(key)));
        m_begun[i] = begun;
    }
    setJobsJson(text(m_begun));
    refresh();
}

void WardensUiBackend::configure(QString configJson) {
    if (!isContextReady()) return;
    setLastError({});
    modules().wardens_module.configureAsyncResult(configJson, answered<QString>([this](const QJsonValue&) {
        // It was about the account before.
        setWardenJson({});
        refresh();
    }));
}

void WardensUiBackend::registerWarden(QString bond) {
    if (isContextReady()) modules().wardens_module.register_wardenAsyncResult(bond, started("register", {}));
}

void WardensUiBackend::addBond(QString amount) {
    if (isContextReady()) modules().wardens_module.add_bondAsyncResult(amount, started("addBond", {}));
}

void WardensUiBackend::unbond(QString amount) {
    if (isContextReady()) modules().wardens_module.unbondAsyncResult(amount, started("unbond", {}));
}

void WardensUiBackend::leaveCohort(QString cohort) {
    if (isContextReady()) modules().wardens_module.leave_cohortAsyncResult(cohort, started("leaveCohort", cohort));
}

void WardensUiBackend::collectBond() {
    if (isContextReady()) modules().wardens_module.collect_bondAsyncResult(started("collectBond", {}));
}

void WardensUiBackend::requestSecret(QString requestJson) {
    if (isContextReady()) modules().wardens_module.request_secretAsyncResult(requestJson, started("requestSecret", {}));
}

void WardensUiBackend::raiseEvent(QString secret, QString action, QString point) {
    if (!isContextReady()) return;
    QJsonObject sent{{"secret", secret}, {"action", action}};
    if (!point.isEmpty()) sent.insert("point", point);
    modules().wardens_module.raise_eventAsyncResult(text(sent), started("raiseEvent", secret));
}

void WardensUiBackend::openRelease(QString secret, QString dossierPath, QString outPath) {
    if (isContextReady())
        modules().wardens_module.open_releaseAsyncResult(secret, dossierPath, outPath, started("openRelease", secret));
}

void WardensUiBackend::disputeRelease(QString secret, QString dossierPath) {
    if (isContextReady())
        modules().wardens_module.dispute_releaseAsyncResult(secret, dossierPath, started("disputeRelease", secret));
}

void WardensUiBackend::audit(QString secret, QString dossierPath) {
    if (isContextReady()) modules().wardens_module.auditAsyncResult(secret, dossierPath, started("audit", secret));
}

void WardensUiBackend::saveDossier(QString secret, QString path) {
    if (isContextReady()) modules().wardens_module.save_dossierAsyncResult(secret, path, started("saveDossier", secret));
}

void WardensUiBackend::clearError() { setLastError({}); }
