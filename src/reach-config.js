'use strict';
module.exports = {
  prefix: 'zovoJenkinsfile',
  triesKey: 'zovoJenkinsfile.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditJenkinsfilePipeline', title: 'Audit Jenkinsfile pipeline', command: 'zovoJenkinsfile.auditJenkinsfilePipeline' },
    { id: 'diffJenkinsfilePipeline', title: 'Compare two Jenkinsfile pipelines', command: 'zovoJenkinsfile.diffJenkinsfilePipeline' },
    { id: 'exportJenkinsfileInventory', title: 'Export Jenkinsfile report', command: 'zovoJenkinsfile.exportJenkinsfileInventory' },
  ],
};
